# satctl：撤銷機制操作指令

`satctl.py` 是在 VM 主機上操作、查看衛星 SMT 撤銷機制的工具。在模擬裡，VM 主機的角色是操作人員／地面站。

## 怎麼執行

有兩個指令，在任何目錄都能直接執行，子指令、參數、輸出完全相同：

| 指令 | 操作的部署 |
|---|---|
| `satctl <指令> [參數]` | `spire-tutorials/docker-compose/nested-spire`（原速用），容器 `nested-spire-*` |
| `satctl_30 <指令> [參數]` | `spire-tutorials/docker-compose/nested-spire_30x`（30 倍速用），容器 `nested-spire_30x-*` |

例如 `satctl status`、`satctl_30 check agent1 agent3`。只打 `satctl`（或 `satctl_30`）、後面不接指令，會列出所有指令的說明。

**安裝（在 VM 執行一次，重複執行也安全）**：

```bash
bash ~/spire/sat-revocation/scripts/install-satctl.sh
```

然後開新的終端機（或執行 `unalias satctl 2>/dev/null; hash -r; source ~/.bashrc`）。它會：

- 在 `~/.local/bin` 建立 `satctl`、`satctl_30` 兩個 symlink，指向這個目錄的同名包裝腳本（共用 `satctl-wrapper.sh`）。用 symlink，所以 `git pull` 後立刻生效。
- `~/.local/bin` 不在 PATH 時，在 `~/.bashrc` 加一行 `export PATH="$HOME/.local/bin:$PATH"`（只加一次）。
- 把 `~/.bashrc` 裡舊的 `alias satctl='python3 ~/spire/sat-revocation/scripts/satctl.py'` 改成註解（它會蓋過新指令），改之前備份成 `~/.bashrc.bak-<日期時間>`。
- 印出建立的 symlink、改了哪幾行，以及 `type satctl satctl_30` 的結果。
- `install-satctl.sh --uninstall`：移除兩個 symlink，還原 alias 那一行（PATH 那一行保留）。

行為說明：

- 兩個名稱是依**資料夾**區分的，不是依 profile。profile 由 `set-env.sh real|x30` 決定；如果在 `nested-spire_30x` 部署了 `real`，`satctl_30` 仍然操作它，只會在 stderr 印出 `warning: satctl_30 expects profile x30 but nested-spire_30x is deployed with real`。
- 每個子指令都先在 stderr 印一行 `deployment: <資料夾>, profile <PROFILE>, x<TIME_SCALE>, containers <前綴>-*`；stdout 和以前完全相同。
- 兩個指令固定各自的資料夾，環境裡 export 的 `NESTED_DIR` 會被忽略（stderr 印 `note: ignoring NESTED_DIR=…`）。
- 那份資料夾沒有部署時，指令會失敗，錯誤訊息裡看得到它在找的容器名稱。
- `satctl.py` 是 Python 程式，**不需要編譯**。不經過包裝腳本，也可以直接執行 `python3 ~/spire/sat-revocation/scripts/satctl.py status`，這時用 `NESTED_DIR` 指定部署（見下面）。

**使用前提**：巢狀 SPIRE 已經用 `set-env.sh <profile>` 啟動（在 `nested-spire` 目錄執行 `bash scripts/set-env.sh x30` 或 `real`）。

| 變數 | 意義 | `real`（報告 §3.2 設計值） | `x30`（報告 §4.2 表 1，30 倍） |
|---|---|---|---|
| `ROOT_CA_TTL` | 根 CA 效期 | `168h` | `336m` |
| `ROOT_AGENT_TTL` | root-agent 的 Agent-SVID 效期 | `48h` | `96m` |
| `NESTED_CA_TTL` | nestedA 要求的中介 CA 效期 | `48h` | `96m` |
| `INTERMEDIATE_TTL` | 中介 CA 實際效期（秒） | `172800` | `5760` |
| `WORKLOAD_SVID_TTL` | 成員 Workload SVID 效期（秒） | `900` | `30` |
| `KEEPER_PROTECT` | root-ca-keeper 的 `-protect` | `48h` | `96m` |
| `TIME_SCALE` | 時間倍速 | `1` | `30` |

換版：先 `bash scripts/clean-env.sh`，再用另一個 profile 跑 `set-env.sh`（只要還有任何部署的容器存在，不論 profile、有沒有 `.env`，`set-env.sh` 都會擋下，要先 `clean-env.sh`）。
目前執行中的版本記在 `nested-spire/.env`（`PROFILE`、`DEPLOYED_AT`、`GIT_COMMIT`），`test-revocation.py`、`check-smt.sh` 的輸出第一行會印出它。

直接執行 `satctl.py` 時，預設操作的是 `~/spire/spire-tutorials/docker-compose/nested-spire` 的環境；要操作別的部署，先設定 `NESTED_DIR`（`satctl`／`satctl_30` 已經替你設好，不需要這樣做）：

```bash
NESTED_DIR=~/spire/spire-tutorials/docker-compose/nested-spire_30x python3 ~/spire/sat-revocation/scripts/satctl.py status
```

`NESTED_DIR` 同時決定狀態檔的位置和容器名稱（`<資料夾名稱>-<服務>-1`，例如 `nested-spire_30x-smt-manager-1`），和 docker compose 的規則相同；`COMPOSE_PROJECT_NAME` 可以覆寫前綴。`test-revocation.py`、`revoke.sh` 也一樣。

## 指令一覽

| 指令 | 做什麼 | 會改變狀態嗎 |
|---|---|---|
| `status` | 撤銷樹的整體狀態，以及每顆衛星目前的狀況 | 否 |
| `matrix [-v]` | 7×7 表格：誰接受誰的 mTLS | 否 |
| `check <agentA> <agentB>` | 立刻讓 agentA 連一次 agentB，顯示雙方的判斷結果和原因 | 否（只會更新 matrix 的紀錄） |
| `spire <agentN>` | SPIRE 目前簽給 agentN 的憑證，以及它們在不在樹上 | 否 |
| `revoke <agentN>` | 撤銷 agentN 的 workload **身分** | **是** |
| `revoke-cert <agentN>` | 只撤銷 agentN **目前這一張** workload 憑證 | **是** |
| `unrevoke <agentN>` | 解除 agentN 的身分撤銷 | **是** |
| `recover-leader` | Leader 停擺（root-agent 結束或自動重啟過）後恢復整顆 Leader 與成員 | **是**（重啟容器） |
| `ground-revoke <agentN> [--wait]` | 從地面下達撤銷 agentN 的身分，Leader 下次過境時套用 | **是**（過境後） |
| `ground-revoke-cert <agentN> [--wait]` | 從地面下達撤銷 agentN 目前這張憑證 | **是**（過境後） |
| `ground-unrevoke <agentN> [--wait]` | 從地面下達解除身分撤銷 | **是**（過境後） |
| `ground-status` | 地面佇列每筆指令的狀態與收據 | 否 |

`<agentN>` 是 `agent1` 到 `agent7`。

每顆衛星的狀態檔在 `nested-spire/telemetry/<衛星>/`（例如 `telemetry/agent3/agent3.json`、
`agent3-agent.json`，Leader 是 `telemetry/leader/leader.json`）。每顆衛星只掛載自己的子目錄，
所以成員無法改寫別顆衛星的回報。

---

## 查看類指令

### `status`：整體狀態

```bash
satctl status
```

顯示內容：

- **Leader 停擺時**，最上面先顯示 `LEADER DOWN: 原因`，並提示用 `satctl recover-leader` 恢復（見下方「Leader 停擺與恢復」）
- **Leader 這一段**
  - epoch、目前的更新序號（update #）、root、最近一次撤銷的序號
  - 樹上有多少葉節點（Agent-SVID 幾個、workload SVID 幾個）、還沒過期的已撤銷憑證數
  - 被撤銷的身分
  - SPIRE 同步狀態：最近一次比對時間、SPIRE 裡的 agent 數和 entry 數、被封鎖（banned）的 agent、因身分撤銷而暫停（suspended）的身分、「SPIRE 已簽發但不在樹上」的 SVID、最近一次 SPIRE 端的變動
- **每顆衛星一行**，workload 和 agent 兩個角色各一行
  - `data age`：這一行資料是多久以前寫的（satnode 每 5 秒寫一次）。超過 15 秒會加 `!`，note 欄顯示 `STALE`，代表該衛星的 satnode 沒在運行（停止、暫停），**這一行的其他欄位都是舊資料**，要看目前狀態請用 `check`
  - `serial`：目前持有的憑證序號
  - `expires in`：剩餘效期
  - `root`：這顆衛星目前套用到第幾版 root；後面有 `*` 代表落後 Leader
  - `floor`：撤銷門檻，比這個序號舊的 root 不再接受（最近一次撤銷或憑證輪替）
  - `PoI`：自己的 PoI 是否有效
  - `in tree`：這張憑證是否在撤銷樹上（向 Leader 即時查詢；`serial`、`root`、`floor`、`PoI` 則是衛星自己回報的）
  - `note`：被撤銷、登記被拒等說明；`NO LEADER CONTACT` 代表這顆衛星超過 30 秒沒收到 Leader 的訊息，此時它拒絕所有同伴（見下方「與 Leader 斷線」）

範例：

```
Leader (smt-manager)  epoch fc87a067  update #66  root 43e6cfb61625c73a..  last revocation #50
  leaves: 14 live (7 Agent-SVID, 7 workload SVID); 5 revoked certificates not yet expired
  revoked identities: none
  SPIRE sync: snapshot 8s ago, 7 agents, 7 entries, banned: none, suspended: none
              issued but not in the tree: none

satellite role      data age  serial      expires in  root    floor  PoI   in tree  note
agent1    workload  3s        E69F8659..  12m33s      #66     #50    ok    yes
agent1    agent     3s        88C82C65..  58m38s      #66     #50    ok    yes
...
agent6    workload  1m01s!    0C1A7D22..  9m10s       #64*    #50    ok    yes      STALE: satnode not writing status (stopped/paused?), values below are old.
```

### `matrix`：7×7 mTLS 結果表

```bash
satctl matrix        # 只列出被拒絕的原因
satctl matrix -v     # 列出全部的原因
```

- 列（row）是發起連線的衛星，欄（column）是被連的同伴。
- `OK` 代表雙方都接受；`REJECT` 代表其中一方拒絕；`?` 代表還沒有紀錄。
- 衛星每 20 秒會互相連一輪，這張表顯示的是最近一次的結果。
- 結果超過 50 秒的格子會加 `*`（例如 `OK*`），並在下方列出原因和時間；列尾的 `STALE` 代表該衛星的 satnode 沒在寫狀態。這些格子**不是目前的狀態**，要確認請用 `check`。

### `check <agentA> <agentB>`：立刻測一次連線

```bash
satctl check agent1 agent3
```

讓 agentA **馬上**連一次 agentB。用的是 agentA 正在使用的憑證、PoI 和 root，做一次真正的 mTLS 加 PoI 交換，不必等每 20 秒一輪的例行連線。

範例（agent1 連 agent3，agent3 的憑證已被撤銷時）：

```
agent1 -> agent3: mTLS + PoI exchange now (2 ms)
  agent1 presented serial BB5696FF.., holds root #39 (floor #39)
  agent3 presented serial 5D26FB40.. (spiffe://example.org/nestedA/agent3/workload)
  agent1's verdict on agent3: REJECT - PoI rebuilds root 126b1828.., matches no root since #39: certificate revoked in update #39
  agent3's verdict on agent1: ACCEPT - PoI matches root #39
  result: REJECTED
```

常見的判斷原因：

| 原因 | 意思 |
|---|---|
| `PoI matches root #N` | 對方的 PoI 算得出第 N 版 root，接受 |
| `matches no root since #N: certificate revoked in update #M` | 對方的憑證在第 M 次更新被撤銷 |
| `...: certificate replaced by a newer SVID (rotated out) in update #M` | 對方拿的是已被輪替掉的舊憑證（例如外洩的舊金鑰），第 M 次更新起不再接受 |
| `matches no root since #N` | 對方的 PoI 對不上任何有效的 root（偽造、過舊或已撤銷） |
| `...: peer possibly not updated yet` | 對方的 PoI 只比門檻舊一兩版，多半是更新正在傳遞；發起端會在 0.5 秒後自動重試一次 |
| `fail-closed: no word from the Leader for ...` | 自己超過 30 秒沒收到 Leader 的訊息，可能漏掉撤銷，所以拒絕所有同伴 |
| `peer rejected us: ...` | 自己接受了對方，但對方拒絕自己 |
| `dial: ...` | 連不上對方（例如對方的容器沒在運行） |

### `spire <agentN>`：SPIRE 簽了什麼、在不在樹上

```bash
satctl spire agent3
```

分成兩段：

- **workload 身分**
  - SPIRE 裡的 registration entry；身分被撤銷時 entry 會被移除，SPIRE 就不再簽發
  - SPIRE 最新簽給它的 SVID：序號、簽發時間、剩餘效期
  - 這張 SVID 在撤銷樹上的狀態（見下表）
  - satnode 手上的憑證是不是同一張
- **Agent-SVID**：SPIRE 記錄的序號、效期、是否被封鎖，以及在撤銷樹上的狀態

樹上的狀態：

| 顯示 | 意思 |
|---|---|
| `IN TREE` | 在撤銷樹上，可以正常使用 |
| `REVOKED (原因)` | 已被撤銷，原因例如 `certificate revoked at the Leader`、`SPIRE: agent banned` |
| `NOT IN TREE: issued by SPIRE but not registered` | SPIRE 簽發了，但持有者沒來登記（例如 satnode 沒在運行），同伴會拒絕它 |
| `not in tree (superseded ...)` | 已被更新的憑證取代、已過期，或還沒登記 |

---

## 撤銷類指令

這三個指令都在 **Leader 上執行**：透過 `docker exec` 進入 Leader 的 smt-manager 容器，使用只存在於容器內部的管理介面。成員衛星無法執行撤銷：成員的容器沒有 Leader 的管理 socket，也沒有掛載 Docker 的控制 socket，所以即使取得成員衛星的 root 也進不了 Leader。（能在 VM 主機上執行 `docker` 的人仍然可以，模擬中把 VM 主機視為地面站／操作人員。）

### `revoke <agentN>`：撤銷身分

```bash
satctl revoke agent3
```

- agent3 目前的 workload 憑證從撤銷樹移除，所有成員在幾毫秒內收到更新並開始拒絕它。
- **同時刪除 SPIRE 裡 agent3 的 registration entry**，nestedA-server 不會再簽發新的 SVID 給它。
- 效果持續到 `unrevoke` 為止。

### `revoke-cert <agentN>`：只撤銷目前這張憑證

```bash
satctl revoke-cert agent3
```

- 只移除 agent3 目前這一張憑證，**身分本身仍然有效**。
- SPIRE 照常簽發；下一次換發（約在效期過半時：x30 約 10 秒、real 約 7.5 分鐘）拿到的新憑證會被接受。
- 適合「這張憑證外洩，但衛星本身沒問題」的情況。

### `unrevoke <agentN>`：解除身分撤銷

```bash
satctl unrevoke agent3
```

- 解除 Leader 上的身分撤銷，並在 SPIRE 重新建立 registration entry（會拿到新的 entry ID）。
- 幾秒內 SPIRE 會簽發新的 SVID，衛星登記後就恢復正常。
- 已經被撤銷的舊憑證不會復活，回來的是新憑證。
- 如果 SPIRE 裡沒有 entry、Leader 也沒有保存可重建的 entry 定義，指令會印出 `SPIRE entry NOT present`、說明衛星**不會**回來，並以錯誤結束；這時要手動在 nestedA-server 上 `spire-server entry create`。

---

## 地面下達撤銷：`ground-*`

上面三個指令是在 Leader 上直接執行、立刻生效。`ground-*` 則是**在地面站下達**：指令進地面站 ground-ctl 容器的佇列（地面金鑰簽章），
smt-manager 在 Leader 過境、星地鏈路通的時候自己來拿，依編號順序套用，再把 Leader 簽章的收據送回地面。設計與規則見
[`功能與使用說明.md`](../功能與使用說明.md) §2.16。

```bash
satctl ground-revoke agent3 --wait
```

```
queued #1 revoke spiffe://example.org/nestedA/agent3/workload, expires 2026-12-05T05:19:57Z: goes up at the Leader's next pass (ground-ctl wait -seq 1)
waiting for the Leader's receipt (next pass)...
#1 revoke   applied   spiffe://example.org/nestedA/agent3/workload  (Leader 05:31:02, root seq 812, 11m5s after queuing)  note: satctl ground-revoke agent3
```

- 不加 `--wait` 時排完就結束，之後用 `ground-status` 看。`--wait` 最多等 30 分鐘；收據是 `applied`、`no-op` 時回傳 0，`rejected`、`expired` 或逾時回傳 1。
- `ground-status` 每筆一行，狀態是 `waiting`（等過境）、`sent`（Leader 已取走、收據還沒下來）、`expiring`（已過期，送上去會被拒）或收據的結果（`applied`、`no-op`、`rejected`、`expired`），最後一行是 Leader 端的進度與錯誤。
- `ground-revoke-cert` 撤銷的是排隊當下狀態檔裡的那張憑證。x30 下憑證約 10 秒就換一張，等到過境時多半已經換掉，Leader 會回 `no-op`（舊的那張本來就不在樹上了）。要讓衛星確實被拒絕，用 `ground-revoke`。
- 地面下達的撤銷，在樹上的原因寫成 `identity revoked by ground command #N`，`status`、`check-smt.sh` 看得到。

## Leader 重新啟動

smt-manager 把撤銷樹、已撤銷的憑證與身分、為了解除撤銷而保存的 entry 定義，寫在 Leader 自己的
`nested-spire/smt-state/smt-state.json`（只掛載給 smt-manager）。重新啟動後沿用同一個 epoch 與序號，
撤銷仍然有效，成員不用重新登記（落後的成員會自動向 Leader 重新同步）。`set-env.sh`、`clean-env.sh`
會換新的金鑰與 CA，所以會清掉這個檔案。

## 與 Leader 斷線

成員超過 30 秒（satnode 的 `-max-leader-silence`）沒收到 Leader 的 heartbeat 或更新，就無法確定自己有沒有漏掉撤銷，
因此**拒絕所有同伴**（fail-closed），直到重新連上。`status` 的 note 欄會顯示 `NO LEADER CONTACT`。

## Leader 停擺與恢復：`recover-leader`

Leader 衛星上的 nestedA-server、smt-manager 和 root-agent 共用同一個網路空間（root-agent 是擁有者）。
所以 root-agent 一結束，另外兩個雖然還顯示 running，其實已經沒有網路，成員 30 秒後全部 fail-closed。

- 憑證效期由部署的 profile 決定（見本文件開頭的表格；`x30` 是設計值**等比例縮小 30 倍**），輪換時機用 SPIRE 本身的規則。
  以下的分鐘數以 `x30` 為例（`real` 乘以 30）：

  | 項目 | 設計值（`real`） | 實驗值（`x30`） | profile 變數 |
  |---|---|---|---|
  | 根 CA（root-server） | 7 天 | 336 分鐘 | `ROOT_CA_TTL` |
  | Leader 衛星：中介 CA（nestedA-server） | 48 小時 | 96 分鐘 | `INTERMEDIATE_TTL`、`NESTED_CA_TTL` |
  | Leader 衛星：root-agent 的 Agent-SVID | 48 小時 | 96 分鐘 | `ROOT_AGENT_TTL` |
  | 成員衛星：Workload SVID | 15 分鐘 | 30 秒 | `WORKLOAD_SVID_TTL` |

- 輪換：中介 CA 與 root-agent 的憑證在效期過半（剩 48 分鐘，設計值每 24 小時）時向地面換發；
  根 CA 由 SPIRE 在過半時準備下一張。
- **根 CA 不會截短中介 CA**：SPIRE 簽出的憑證不能超過簽發者自己的到期時間，而 SPIRE 要到根 CA 剩 1/6（56 分鐘）
  才換用下一張，最後那段時間簽出的中介 CA、root-agent 憑證會不到 96 分鐘。地面站的 `root-ca-keeper`
  （`sat-revocation/cmd/root-ca-keeper`）每 10 秒檢查：根 CA 剩餘效期 ≤ 中介 CA 效期 ＋ 1 分鐘時，就啟用已準備好的下一張根 CA。
  中介 CA 效期從 SPIRE 的 downstream entry 讀取（換 profile 會自動跟著變），`-protect`（profile 的 `KEEPER_PROTECT`）涵蓋 root-agent 的 `agent_ttl`。
  紀錄：`docker compose logs root-ca-keeper`。
- 對斷線的容忍度：情境 1（24 分鐘）任何時刻開始都撐得過；情境 2（48 分鐘）剛好等於半個效期，
  若斷線正好在換發前開始，鏈路恢復時憑證也正好到期；情境 3（120 分鐘）一定超過中介 CA 效期。
- smt-manager 每 10 秒從 nestedA-server 更新信任根（`bundle show`），根 CA 輪換後串到新根的憑證才能登記。
- root-agent 設了 `restart: unless-stopped`：如果它還是結束了，Docker 會自動重新啟動它，
  星地鏈路恢復後它會重新認證（x509pop）。
- 但 nestedA-server、smt-manager 仍掛在已經不存在的舊網路空間，必須依序重啟。`status` 和儀表板會顯示原因：

```bash
satctl recover-leader
```

依序重啟 root-agent（等它重新認證）→ nestedA-server → smt-manager（從狀態檔載回撤銷樹），
再把停掉的成員 agent／satnode 重新啟動。root-agent 要能連到 root-server，所以**星地鏈路必須是通的**；
不通時指令會說明原因並結束，等下次過境再執行即可。撤銷樹、已撤銷的身分都會保留。

---

## 常見操作流程

**撤銷一顆衛星並確認效果**

```bash
satctl revoke agent3
satctl check agent1 agent3    # 應該是 REJECT
satctl spire agent3           # entry 已移除、憑證 REVOKED
satctl unrevoke agent3
sleep 30
satctl check agent1 agent3    # 恢復 OK
```

**整體健康檢查**

```bash
satctl status
satctl matrix
```

## 其他相關腳本

| 腳本 | 用途 |
|---|---|
| `test-revocation.py` | 完整的端對端撤銷測試（T0–T11），測試中會暫時撤銷再還原 agent2、3、4、6、7，並短暫停止 satnode2。T10、T11 會切斷星地鏈路、讓 root-agent 結束再用 `recover-leader` 恢復。實驗用 30 秒 TTL 下約需 15 分鐘；`test-revocation.py ground` 只跑 T10、T11（約 4 分鐘） |
| `show-mtls.sh` | 舊名稱，直接執行 `satctl matrix` |
| `revoke.sh` | 舊版的撤銷指令（功能同 `satctl revoke`／`revoke-cert`／`unrevoke`） |
| `check-smt.sh` | 比對 SPIRE、Leader（即時狀態）、成員三方，詳見下方「check-smt.sh 的比對方式」 |
| `verify-leaf-hashes.sh` | 確認**運行中**撤銷樹的葉節點值等於各衛星目前憑證的 SHA-256（openssl 計算） |
| `collect-svids.sh` | 把目前的 SVID 抓下來存檔 |
| `go run ./cmd/smt-demo` | **離線模擬**：用存下來的憑證在程式內自己建樹、模擬撤銷，與運行中的系統無關 |

`check-smt.sh`、`verify-leaf-hashes.sh`、`collect-svids.sh` 遇到拿不到 SVID 的衛星（agent 停止、身分被撤銷）會列出原因並繼續檢查其他衛星。

### check-smt.sh 的比對方式

```bash
bash ~/spire/sat-revocation/scripts/check-smt.sh
```

- 每顆衛星的回報檔裡有它持有的葉節點、PoI 和 Leader 簽過的 root。check-smt.sh 把 7 顆衛星的回報檔一次交給 Leader
  （`smt-manager admin verify`，只在 Leader 容器內的管理 socket，唯讀）。Leader 從它保留的歷史（最近 5000 版）找出**成員持有的那一版**
  root，檢查兩件事：成員的 root 和 Leader 當時簽的完全相同（root、門檻、時間、簽章），以及成員的葉節點＋PoI 能重建出那一版 root
  （和衛星互驗用的是同一個函式）。
- 所以**不需要樹在檢查期間靜止**：成員落後 Leader 一兩版也能正確檢查。在 `x30`（樹約每秒更新一次）下同樣適用，不再整輪重做。
- 看起來是「輪替中」的列（成員手上的憑證和 SPIRE 目前提供的不同，或 SPIRE 提供的憑證還不在樹上），只對那顆衛星 3 秒後重查一次；仍不一致才判 MISMATCH。
- 7 顆衛星的 SVID 同時取 4 顆，一次檢查約 2–3 秒。

| 結果 | 意思 |
|---|---|
| `OK` | 一致；`(behind N)` 表示成員落後 Leader N 版（正常的傳遞延遲） |
| `REVOKED (...)` | 憑證或身分已撤銷，屬預期，不算錯誤 |
| `NO SVID` | SPIRE 沒有提供 SVID（agent 停止等） |
| `UNCHECKED` | Leader 已經沒有保留成員持有的那一版 root，無法檢查；不算 OK 也不算 MISMATCH |
| `MISMATCH: ...` | epoch 不同、成員比 Leader 新或沒有 root、root 與 Leader 簽的不同、PoI 無法重建 root、憑證與 SPIRE 不同、SPIRE 的憑證不在樹上，或成員低於撤銷門檻且回報已超過 5 秒沒更新（同伴會拒絕它） |

欄位 `member root` 是成員持有的 root 序號與查表結果（`found`／`not-kept`／`ahead`／`epoch-mismatch`／`no-root`），`PoI` 是能否重建（`ok`／`FAIL`／`-`）。
有 MISMATCH 時結束碼為 1；只有 UNCHECKED 時結束碼為 0，並另外印一行說明。

需要新版的 smt-manager（有 `admin verify`）：同步程式後要用 `set-env.sh` 重新部署（它會重新編譯 smt-manager）。

## 注意事項

- 撤銷類指令會真的改變運行中的系統，請確認衛星名稱再執行。
- 在 SPIRE 直接操作也會同步到撤銷樹，例如在 nestedA-server 上執行 `spire-server agent ban`、`entry delete`，對應的葉節點會在約 0.1 秒內被撤銷。
- 被 `agent ban` 的 agent 程序會直接結束；解除（`agent evict`）後要重啟該 agent 和 satnode 的容器才會恢復。
