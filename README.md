# TInjector

基于 Frida 17 Zymbiote 思路的轻量 Android Zygote 注入器。

将目标 SO 加载到 `zygote` / `zygote64`，找到 `android.os.Process.setArgV0` 在 ART boot heap 中的 ArtMethod 槽位，替换为 SO 中的 hook 函数地址。之后每个子进程启动调用 `setArgV0` 时，hook 函数自动执行。

## 编译

```sh
$ANDROID_NDK_HOME/ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk
```

产物：

```text
libs/arm64-v8a/tinjector       # 注入器可执行文件
libs/arm64-v8a/libtestso.so    # 示例注入 SO
```

## 使用

```sh
tinjector [-32|-64] [-s symbol] <so 路径>
```

示例：

```sh
/data/local/tmp/tinjector -64 /data/local/tmp/libtestso.so
/data/local/tmp/tinjector -64 -s init /data/local/tmp/libtestso.so
```

默认 hook 符号为 `init`。

## Hook 函数签名

```cpp
extern "C" void init(JNIEnv *env, jobject clazz, jstring nice_name);
```

`nice_name` 是 Android 在进程特化时传入的进程名（即包名）。示例 `libtestso.so` 打印每个调用后，通过 `dlsym` 解析并调用原始的 `android_os_Process_setArgV0`，保持进程命名行为不变。

## 占位字符串

`libtestso.so` 内置 3 个 48 字节占位字符串，注入后由 `tinjector` 扫描替换为实际地址的 hex 字符串：

| 变量 | Sentinel | 替换内容 |
|------|----------|----------|
| `g_setarg0_slot` | `@@TINJECT_SA00_` | 被修改的 setArgV0 ArtMethod 槽位地址 |
| `g_so_start` | `@@TINJECT_SO01_` | 注入 SO 的起始地址 |
| `g_so_end` | `@@TINJECT_SO02_` | 注入 SO 的结束地址 |

在 `init()` 中通过 `hexstr_to_addr()` 读取即可获得这三个运行时地址。

## 隐藏模块 (hide_soinfo)

`core/` 目录提供 `tinjector_hide` 静态库，编译进注入 SO 后可在 `init()` 中调用：

```cpp
#include "hide.h"

// 从 linker 的 soinfo 链表中摘除，对 /proc/maps 扫描及 linker 遍历隐身
hide_soinfo("libyour_so_name.so");
print_soinfos();  // 打印当前链表验证
```

## SELinux

SELinux enforcing 时 zygote 无法读取 `/data/local/tmp`（该目录 label 为 `shell_data_file`）。注入器会在远程 `dlopen()` 前执行 `setenforce 0`，patch 完成后恢复。同时注册 `atexit` 回调防止异常退出导致设备处于 permissive 状态。

## 真机测试

```sh
adb push libs/arm64-v8a/tinjector /data/local/tmp/tinjector
adb push libs/arm64-v8a/libtestso.so /data/local/tmp/libtestso.so
adb shell 'su -c "chmod 755 /data/local/tmp/tinjector; chmod 644 /data/local/tmp/libtestso.so"'
adb shell 'su -c "/data/local/tmp/tinjector -64 /data/local/tmp/libtestso.so"'
adb logcat -c
adb shell 'am force-stop com.android.settings'
adb shell 'am start -n com.android.settings/.Settings'
adb logcat -d | grep TInjectTest
```

预期输出：

```text
TInjectTest: init called pid=<pid> argv0=com.android.settings
TInjectTest: patched slot: 0x..., so: [0x... - 0x...]
```

部分 ROM 启动应用时会附带启动辅助进程，出现 `<pre-initialized>` 或 vendor 服务进程名属于正常现象。
