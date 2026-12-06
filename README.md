# steam_ach —— Steam 成就直通工具

## 最快用法：下载 exe，双击就用

不想折腾 Python？到 [Releases](https://github.com/ahuang-huang/steam-ach/releases) 下载 `steam_ach.exe`，双击打开向导（单文件，约 10MB，无需安装）。

```
steam_ach.exe 恶魔轮盘 --list
steam_ach.exe 恶魔轮盘 --unlock "3,7,9"
```

首次运行会在 exe 同目录生成 `steam_ach_dll.txt`（记住可用的接口 DLL），删掉无妨。

---

输入 **游戏名 + 成就名**（中文、英文都行），直接点亮 Steam 成就。不用开游戏、不用改存档。
支持**一次刷多个**：`1,3,5` / `1-5` / `all` 都行。

原理：脚本加载 Steam 官方的 `steam_api64.dll`，用 Steamworks 的 `ISteamUserStats`
接口设置成就标记，再 `StoreStats()` 提交给 Steam 客户端 —— 和游戏自己解锁成就走的是同一条通道。

---

## 一、运行环境

### 必须有

| 项目 | 要求 | 说明 |
| --- | --- | --- |
| 系统 | Windows 10 / 11，**64 位** | 32 位系统跑不了（Steam 客户端本身也是 64 位） |
| Python | **3.9 及以上，必须 64 位** | python.org 官网下载的默认就是 64 位；安装时勾上 **Add python.exe to PATH** |
| Steam | 客户端正在运行且**已登录** | 脚本通过本地 Steam 客户端提交，不是走网页 |
| 游戏 | 你的账号**拥有**该游戏 | 家庭共享的游戏读不到成就 |
| 游戏 | **至少启动过一次** | 否则 Steam 上没有它的成就档案，读出来是空的 |

### 从零安装（大约三分钟）

1. 装 Python：<https://www.python.org/downloads/windows/> 选 “Windows installer (64-bit)”，
   安装第一步**勾上 Add python.exe to PATH**，然后一路 Next。
2. 验证位数。打开 cmd（不是 PowerShell 也行），输入：

   ```bat
   python -c "import struct;print(struct.calcsize('P')*8)"
   ```

   输出 `64` 就对了；输出 `32` 或者提示找不到 python，说明装错或没加 PATH。
3. 打开 Steam 并登录，把要刷的游戏**启动到主菜单再退出一次**（只需做一次）。
4. 双击 `解锁成就.bat`，按提示输入游戏名和成就。

### 不需要什么

- ❌ **不需要管理员权限** —— 普通用户运行即可，全程不写系统目录、不改注册表
- ❌ **不需要联网** —— 解锁全程只和本地 Steam 客户端通信；
  只有 `--search`（查 AppID）和补全中文名时会连 Steam 商店接口
- ❌ **不需要开游戏** —— 反而建议先把游戏关掉，免得它用自己的存档把状态覆盖回去
- ❌ **不需要装第三方库** —— 只用 Python 标准库（ctypes / urllib / winreg 等）
- ❌ **不需要手动准备 DLL** —— 会自动从已装游戏里借一个能用的（见第四节）

### 可能被拦的情况

- **杀毒软件 / Windows Defender** 可能提示：程序会加载 `steam_api64.dll`、和 Steam 客户端进程通信，
  行为上像“修改别的程序”，容易被启发式规则盯上。加信任即可；用 PyInstaller 打包成 exe 后误报概率更高。
- **公司电脑 / 学校机房** 可能被组策略或沙箱限制（读不到 Steam 目录、禁止加载外部 DLL）。
- **Steam 处于离线模式** 时能读能写，但不会同步到网页，重新上线后才会刷新。

### 版本兼容

- 只支持 **Steam 客户端**（桌面端），不支持 Steam Deck 的 Linux 环境、不支持网页版。
- Steam 客户端大版本更新后，个别游戏的 schema 缓存位置或格式可能变化；
  症状是“成就列表能读但名字全变英文”，此时进游戏跑一次让它重新缓存即可。

## 二、中文支持

- **成就名**：优先读 Steam 本地 schema 缓存（`appcache/stats/`）里的简体中文名，
  所以 `--unlock "复工"`、`--unlock "万人迷"` 都能直接匹配，列表里也显示中文和中文描述。
- **游戏名**：优先匹配 Steam 本地缓存里的中文名；内置了 80 多个常见游戏的中文名；
  实在认不出来的中文名，会让你从**已安装的游戏**里选一次，选完自动记住（存到同目录的 `游戏别名.json`，以后直接可用）。
- 想同时看英文名：加 `--english`。

## 三、怎么用

### ① 最省事：双击 `解锁成就.bat`

不带参数时进入向导，输入框由 cmd 自己读（不经过 Python 的 input，最稳）：

```
   ===== Steam achievement wizard =====

   Press Enter on an empty line to quit.

   1) Game name or AppID: 星露谷物语
   ... 列出 49 个成就 ...
   Tip: you can do several at once --  3,7,9   or   1-5   or   all (everything)
   2) Achievements (Enter = quit): 3,7,9
```

### ② 命令行：直接带参数

```bat
python steam_ach.py 星露谷物语
```

它会列出所有成就、序号、当前状态，然后让你输入要操作哪些：

```
  共 49 个成就，已解锁 15 个

 #   状态    API 名称                          成就名称
 ──────────────────────────────────────────────────────────────
 1   ✔ 已解  1                                 牛仔
 ...

  可一次填多个： 3,7,9  或  1-5  或  all（全部）  或  复工,梭哈
  要操作的成就（回车退出）: 万人迷,牛仔
```

### ③ 一次刷多个：四种写法

| 输入 | 效果 |
| --- | --- |
| `3,7,9` | 指定几个（逗号、空格、分号、中文逗号都认） |
| `1-5` | 连续区间 |
| `3,7,9-11` | 混合写法 |
| `梭哈,见好就收` | 直接写成就名，支持中文 |
| `all` / `全部` / `a` / `*` | 全部成就（**会先弹确认**） |
| `!3` | 前缀 `!` 是反向操作：把这个成就撤掉（仅交互模式；命令行请用 `--lock`） |

区间和 `all` 在**命令行里同样有效**（`--unlock "1-5"`、`--unlock "all"` 都行）。

多个一起刷时，会逐个报进度，结束给汇总：

```
• 批量解锁：共 2 个
  (1/2) 解锁中：见好就收
  (2/2) 解锁中：以神之名
✔ 解锁成功：见好就收  2026-11-29 16:53
✔ 解锁成功：以神之名  2026-11-29 16:53

• 批量解锁结束：成功 2 个，失败 0 个
```

> 想先看效果、又不想真写入，加 `--dry-run`：它只列将解锁哪些，不碰 Steam。

### 常用命令

```bat
:: 列出成就（不改任何东西）
python steam_ach.py 星露谷物语 --list
python steam_ach.py 哈迪斯 --list --desc --english

:: 按中文成就名解锁（名字里有空格要加引号）
python steam_ach.py 哈迪斯 --unlock "复工"
python steam_ach.py 星露谷物语 --unlock "万人迷" "牛仔"

:: 一次多个：逗号 / 区间 / AppID 都行
python steam_ach.py 恶魔轮盘 --unlock "#2,#3,#4,#7"
python steam_ach.py 恶魔轮盘 --unlock "1-5"
python steam_ach.py 413150 --unlock "#1"

:: 按 API 名解锁
python steam_ach.py 哈迪斯 --unlock AchAresKills AchBeatCharon

:: 全成就（会二次确认）
python steam_ach.py 星露谷物语 --unlock-all

:: 反向操作：取消成就 / 清空全部
python steam_ach.py 哈迪斯 --lock "复工"
python steam_ach.py 星露谷物语 --reset-all

:: 只看匹配结果，不写入
python steam_ach.py 哈迪斯 --unlock "复工" --dry-run

:: 查游戏 AppID / 查 DLL 现状
python steam_ach.py --games
python steam_ach.py --search 黑神话
python steam_ach.py --dll-info

:: 输入不了字时先跑这个自检
python steam_ach.py --self-test
```

### 完整参数

| 参数 | 说明 |
| --- | --- |
| `游戏` | 游戏名（中文/英文，可用部分匹配）或 AppID |
| `--appid N` | 直接指定 AppID |
| `--list` | 列出全部成就 |
| `--desc` | 列表附带成就描述（有中文就用中文） |
| `--english` | 同时显示英文成就名 |
| `--unlock 名称...` | 解锁，支持中文名 / 英文名 / API 名 / `#序号`，可重复，也可用逗号连写 |
| `--unlock-all` | 解锁全部 |
| `--lock 名称...` | 取消成就（同样支持逗号与区间） |
| `--reset-all` | 清空该游戏全部成就与统计（不可逆） |
| `--dry-run` | 只显示匹配结果，不写入 |
| `-y/--yes` | 跳过所有确认 |
| `--dll 路径` | 手动指定 `steam_api64.dll`（一般用不到） |
| `--games` / `--search` / `--dll-info` / `--self-test` | 查 AppID、查 DLL、环境自检 |

## 四、DLL 是怎么挑的

这一步以前最容易出问题，现在会自动处理，但你最好知道它在干什么：

1. **先验货再使用**：真正用 `LoadLibrary` 加载一遍，检查 `SteamAPI_Init`、`SteamAPI_Shutdown`、
   `SteamAPI_RunCallbacks`，以及至少一个 `ISteamUserStats` 访问器。缺一个就跳过。
2. **按顺序试**：`--dll` 手动指定 → 上次成功过的 → 脚本所在目录 / 当前目录 → Steam 根目录 →
   各个已安装游戏的目录（含三层子目录）。最多试 6 个，全不行才报错，并说明每个为什么不行。
3. **记住结果**：成功后把路径写进同目录的 `steam_ach_dll.txt`，下次直接用。
   删掉这个文件、或那个游戏卸载了，它会自动重新挑。

所以你**不需要**手动指 DLL。真遇到个别游戏挑不出来，看下面「常见问题 3」。

## 五、常见问题

**1. `SteamAPI_Init() 失败`**
Steam 没开、没登录，或者 Python 是 32 位的。先打开 Steam 登录，再
`python -c "import struct;print(struct.calcsize('P')*8)"` 确认输出 `64`。

**2. `没能读到该游戏的成就数据`**
- 这个 AppID 不是你的（没买 / 家庭共享受限）
- 游戏从没启动过 → 先进游戏到主菜单再退出，然后重试
- 这游戏没有成就，或成就完全由厂商服务器管理（部分网游）

**3. `找不到 ISteamUserStats 访问器` / `缺 SteamAPI_Init` / 程序一闪就退**

这几种都是**借来的 DLL 不合适**，不是游戏的问题：

- 有的游戏自带的 `steam_api64.dll` 是精简版，缺 `SteamAPI_Init`
- 有的（比如老版 Cuphead 的）缺 `SteamInternal_FindOrCreateUserInterface`

新版已经会自动跳过这类 DLL 继续试下一个。如果全试完还失败，就手动指一个可用的：

```bat
python steam_ach.py "游戏名" --list --dll "D:\Steam\steamapps\common\某个游戏\steam_api64.dll"
```

挨个试已装游戏的 DLL，通常能试到一个能用的（提示词优化器那台机器上，能用的那个来自
`Buy a Croquette\www\lib\steam_api64.dll`）。

**4. 游戏中文名认不出来**
说明这个游戏既不在 Steam 本地缓存里，也不在内置别名表里。会提示你从已安装列表选一次，
选完自动记住；也可以自己往 `游戏别名.json` 里加，格式 `{"中文名": "Steam 上的英文名"}`；
或者直接用 AppID。

**5. 成就中文名显示成英文**
这个游戏的 schema 缓存里没有中文（或 Steam 从没缓存过它的 schema）。
进游戏跑一次再退出，Steam 就会把 schema 缓存下来；实在没有就用 `#序号`。

**6. 解锁了但游戏里没变**
Steam 客户端有缓存，重启 Steam 或重进游戏才会刷新；如果游戏是按自己的统计重新计算成就的，
它可能把你的改动覆盖回去 —— 这种游戏只能靠实际玩或者改存档。

**7. 成就名对不上 / 提示「有多个候选」**
先用 `--list` 看真实名字，再 `--unlock "#序号"`。也可以用 `--dry-run` 验证匹配到的是不是你要的那条。
提示多个候选时，用更完整的名字，或者直接用 `#序号`。

**8. 网页上不显示**
到 `个人资料 → 游戏 → 该游戏 → 成就` 页面点一下刷新；确认个人资料没把游戏详情设为私密。

**9. 敲键盘没反应 / 无法输入任何东西**

先跑一次自检，它会告诉你输入到底能不能用：

```bat
python steam_ach.py --self-test
```

| 现象 | 原因 | 解法 |
| --- | --- | --- |
| 自检里 `控制台代码页: 输入 65001` | CP 65001 会让部分中文系统的键盘输入失灵 | 先执行 `chcp 936`，再运行 |
| `标准输入 isatty=False` | 在 PyCharm / VS Code 的「输出」窗格里运行，输入传不进去 | 用 cmd / PowerShell，或双击 `解锁成就.bat` |
| 不想折腾交互 | — | 直接用参数：`python steam_ach.py 星露谷物语 --unlock 万人迷` |

程序本身不会改控制台代码页（`chcp 65001` 正是之前"无法输入"的元凶）。

## 六、注意

- 改动直接写进你的 Steam 账号，**不可撤销**（`--lock` 能取消，但时间戳等痕迹清不掉）。
- 这违反 Steam 用户协议，理论上存在被判定异常的风险；**不要在有 VAC / 竞技反作弊的联机游戏里用**。
- 只在**自己的**账号上用。帮别人解锁、拿成就去交易都属于滥用。
- 建议操作前先关掉游戏本体，避免它用自己的存档把状态覆盖回去。
- 一次刷很多条时，Steam 偶尔要等几秒才刷新到网页，别急着重复执行。

## 七、文件说明

| 文件 | 作用 |
| --- | --- |
| `steam_ach.py` | 主程序 |
| `解锁成就.bat` | 双击入口（向导） |
| `steam_ach_dll.txt` | 记住上次可用的 DLL，可随时删 |
| `游戏别名.json` | 中文游戏名 → Steam 名的映射（用到才生成） |
| `README.md` | 本文件 |

---

原始版本由原作者编写并授权整理发布；本仓库按原样提供，不附带任何担保。许可证见 `LICENSE`（MIT）。
