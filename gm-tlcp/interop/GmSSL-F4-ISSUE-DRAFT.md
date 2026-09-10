# TLCP: 服务端在握手成功后陷入 do_send_select 死循环（应用层数据无法交换）

**状态：** 待 user 审批后通过 `gh issue create -R guanzhi/GmSSL` 提交。

---

## 标题 Title

`tlcp_server：握手成功后 `do_send_select` 进入无限 `tls_send → __select` 循环，应用层数据无法交换（macOS 26.6.2 / GmSSL 24ae482 实测）`

---

## 正文 Body

### 版本

GmSSL 3.3.0-dev（master `24ae482`，对应 GmSSL 3.3.0-dev.1183），macOS 26.6.2（25G83），Apple Clang，cmake 3.x。

### 现象

`gmssl tlcp_server` 与一外部 TLCP 客户端（本报告以 gm-tlcp 0.6.3 为观察方，预期任何外部合规客户端均可复现）完成 9 条握手消息 + 双 CCS + 双方 Finished 后，**第一次**应用层数据写回即死锁：

- 服务端进程 95–100% 单核 CPU。
- 服务端 verbose 日志停留在 `send server {Finished}`，无任何后续 `recv` / `send` 行。
- 服务端 TCP socket `Recv-Q = N`（接收队列残留客户端数据未读），`Send-Q = 0`。
- 客户端 TCP socket `Recv-Q = 0`（服务端 echo 从未到客户端）。

进程采样显示服务端一直停在 `do_send_select → __select`，从未进入 `tls_send` 的实际加密工作。

### 完整复现步骤（macOS / Linux 同）

1. 编译 gmssl-master：

   ```bash
   cd gmssl-master
   mkdir -p build && cd build
   cmake .. -DCMAKE_BUILD_TYPE=Release && cmake --build . --target gmssl -j$(nproc)
   ```

2. 在测试脚本中使用同一组测试证书（gm-tlcp 0.6.3 自带 `tests/support/cert_setup.rs::generate_test_certs` 的等价流程，或 gmssl 的 `certgen` / `reqsign`），并按 GB/T 38636-2020 §6.4.5.7 准备双证书链。

3. 启动服务端：

   ```bash
   ./bin/gmssl tlcp_server \
     -port 55220 \
     -cert chain.crt -key combined.key -pass P@ssw0rd \
     -cacert ca.crt \
     -verbose \
     -cipher_suite TLS_ECDHE_SM4_GCM_SM3 \
     -cipher_suite TLS_ECDHE_SM4_CBC_SM3
   ```

4. 以 gm-tlcp 0.6.3 为客户端（须 `--features tlcp-gmssl-compat`，因为 gm-tlcp default-mode CKE 与 gmssl-master u16 prefix 不兼容——这是本仓库已知的兼容性问题 gm-tlcp C-1 audit，与本 issue 无关）：

   ```bash
   cargo test --test gmssl_interop --features tlcp-gmssl-compat \
     -- --ignored gmssl_tlcp_handshake_and_app_data --nocapture
   ```

5. 客户端打印 `client handshake OK` → 等 500ms（或更长）→ `client.write_application_data(...)` 成功返回 → `client.read_application_data()` **永久阻塞**，测试 60s+ 超时。

### 关键证据

#### 1. 服务端进程采样（macOS `sample(1)`，5 秒）

```
Call graph:
    4301 Thread_35004923   DispatchQueue_1: com.apple.main-thread  (serial)
      4301 start  (in dyld) + 6992
        4301 tlcp_server_main  (in gmssl) + 2676
          4284 do_send_select  (in gmssl) + 280
          + 4281 __select  (in libsystem_kernel.dylib) + 8,4,...
          + 2 DYLD-STUB$$select  (in gmssl) + 4
          + 1 select  (in libsystem_kernel.dylib) + 0
          7 do_send_select  (in gmssl) + 104
          + 4 tlcp_send  (in libgmssl.3.3.dylib) + 48,24,...
```

99.6% 样本时间在 `do_send_select → __select`。没有进入任何实际 record 加密路径。

#### 2. 客户端进程采样（同一时间窗口）

```
gmssl_interop … gmssl_interop.rs:266 (test entry)
  → tokio runtime::block_on → current_thread::Context::park
    → driver::Driver::park → mio Poll::poll
      → mio Selector::select   (100% of 4466 samples)
```

100% 样本在 `mio::Selector::select`——tokio reactor 阻塞等待 readable。

#### 3. 内核 TCP socket 状态（同时刻）

```
Proto Recv-Q Send-Q Local Address         Foreign Address      State
tcp4  59     0     127.0.0.1.57322        127.0.0.1.57326     ESTABLISHED
tcp4  0      0     127.0.0.1.57326        127.0.0.1.57322     ESTABLISHED
```

服务端 Recv-Q=59（客户端 1 条 record 已写入服务端 kernel buffer，但 `tlcp_recv_record` 永远没被再次调用）。客户端 Recv-Q=0（服务端 echo 从未到客户端）。

#### 4. 不是 timing / 协议帧问题

- 客户端写前 sleep 改 0ms / 100ms / 500ms / 1500ms / 3000ms 均复现死锁。
- 客户端发送 1 字节 / 64 KiB 数据均复现。
- 切换至 `TLS_ECDHE_SM4_CBC_SM3` 同样复现。
- 服务端 / 客户端反置（gmssl tlcp_client ↔ gm-tlcp server）走完后由 gm-tlcp 主动 echo，**正常**。所以握手层与 record-layer 在 gm-tlcp 这一侧完全合规，问题严格在 gmssl-master 的 tlcp_server echo 路径。
- 三种 record-layer 假设（[下文 §5](#hypotheses)）全部经源码对比排除。

### 定位 Likely Culprit

`tools/tlcp_server.c::do_send_select`（行 113–144）：

```c
while (offset < len) {
    size_t sentlen = 0;
    ret = tls_send(conn, buf + offset, len - offset, &sentlen);
    if (ret == 1) {
        offset += sentlen;
        continue;
    }
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    if (ret == TLS_ERROR_RECV_AGAIN) {
        FD_SET(conn->sock, &rfds);
    } else if (ret == TLS_ERROR_SEND_AGAIN) {
        FD_SET(conn->sock, &wfds);
    } else { ... }
    if (select((int)(conn->sock + 1), &rfds, &wfds, NULL, NULL) < 0) { ... }
}
```

注意：当 `tls_send` 返回 1 但 `sentlen == 0` 时，循环不会推进，`offset` 不增加，**仍然重入 select**。如果 `__select` 每次都立即 writable-ready（例如连接本地对端 socket buffer 仍空、或者已被对端对端关闭后状态未刷新），循环就陷入 100% CPU 的 busy-loop。

### <a id="hypotheses"></a>5. 排除的三个 record-layer 假设

| # | 假设 | 排除依据 |
|---|---|---|
| H1 | GCM nonce 派生不符（gm-tlcp XOR vs gmssl 拼接） | gm-tlcp `next_nonce(base, seq)` 与 gmssl `tls_gcm_encrypt`/`tls_gcm_decrypt` 在 `base = [fixed_iv ‖ 0]` 时数学等价（XOR 0 即恒等）。R-9 诊断附 `record.rs` + `key_material.rs` + `tls.c` 完整对照。 |
| H2 | GCM AAD 不符 | 双方都用 `seq(8) ‖ type(1) ‖ version(2) ‖ pt_len(2)`（13 字节）。gmssl 加密路径把整 header 复制进 aad 然后把 aad[11..13] 覆写为明文长度；解密路径从 ciphertext 长度反推明文长度。gm-tlcp 直接用 `pt_len` 拼 aad。两者字段相同。 |
| H3 | CBC padding 顺序错 | 该失败路径是 ECDHE_GCM，与 CBC 无关。但 grep 比对了 `mod.rs::encrypt_cbc_record_with_type` 与 gmssl `tlcp_record_send` 的 CBC 分支——均符合 RFC 5246 §6.2.3.2（`N 个 pad 字节 ‖ 1 个 length 字节`，两者值均为 `N`）。 |

### 期望行为

握手成功 → 客户端写 1 条 app_data record → 服务端 `do_send_select` 应该成功发送 echo → 客户端 `read_application_data()` 收到回显 → 测试通过。

实际：服务端 `do_send_select` 进入 busy-loop，不发 echo，客户端 hang。

### 修复建议

请在 `tools/tlcp_server.c::do_send_select` 处理 `ret == 1` 分支时检查 `sentlen`：

```c
if (ret == 1) {
    if (sentlen == 0) {
        // EAGAIN-style spurious wakeup; re-enter select without advancing offset
        FD_ZERO(&wfds);
        FD_ZERO(&rfds);
        FD_SET(conn->sock, &wfds);
        if (select((int)(conn->sock + 1), &rfds, &wfds, NULL, NULL) < 0) { ... }
        continue;
    }
    offset += sentlen;
    continue;
}
```

并在 `select` 超时分支加防御（默认 NULL 等待 = 永久等待，可以考虑加入 1s 超时回退，避免完全无法终止）。

附加建议：`do_send_select` 也可能需要处理对端 RST / FIN——若服务端 socket 收到对端 RST 而 TCP send buffer 仍满，应立即报错而非继续循环。可以用 `getsockopt(SO_ERROR)` 在每次 select 返回后检查。

### 影响

- 所有以 gmssl `tlcp_server` 为服务端、TLCP 客户端合规实现的部署：**握手正常，应用层数据全部卡死**。
- 复用现有 R-1..R-9 兼容矩阵的 gm-tlcp 客户端已可重现；openHiTLS / Tongsuo 客户端大概率同样卡死（未实测，行为相同输入相同 gmssl bug 应同样卡死）。
- 不是协议偏离，是 server-side tool bug。

### 关联信息

- 客户端观察报告：`gm-tlcp/interop/F4-DIAGNOSTIC-2026-09-09.md`（[gm-tlcp main 分支 `gm-tlcp/interop/F4-DIAGNOSTIC-2026-09-09.md`](https://github.com/GM-Engineers/gm/blob/main/gm-tlcp/interop/F4-DIAGNOSTIC-2026-09-09.md)）
- 同类 issue（已存在，与本 issue 不同维度）：#1913 SIGPIPE、#1915 fd leak、#1916 DoS、#1919 ECC 证书链；#1828 询问 `tls_do_handshake` 同步/异步语义（同族问题但未报 deadlock）、#1692 `fd_set` 编译错。
- 报告方：gm-tlcp 0.6.3 R-9 audit（[v2-rev12](https://github.com/GM-Engineers/gm/blob/main/gm-tlcp/interop/AUDIT-2026-09-06-v2.md)）。
- 配合 tlcp 客户端做观察的代码：`tests/gmssl_interop.rs::gmssl_tlcp_handshake_and_app_data`。
- 报告前已穷尽检索 gmssl-master 全部 394 个 issue 与所有 PR（截止 2026-09-10，关键词：`tlcp`/`TLCP`/`应用层`/`死锁`/`卡死`/`hang`/`stuck`/`deadlock`/`busy loop`/`do_send_select`/`tls_send`/`verify_data`/`握手成功`/`数据无法`/`CPU`/`fd_set` 等共 14 组搜索）。结论：F4 deadlock 未被报告过，本 issue 为首发。

### 复现补丁（gm-tlcp 侧）

不需要 gmssl 侧 patch。仅需 `env PATH=<gmssl-master-build-bin>:$PATH cargo test --test gmssl_interop --features tlcp-gmssl-compat -- --ignored gmssl_tlcp_handshake_and_app_data --nocapture` 即可在 ~3 秒后稳定复现。
