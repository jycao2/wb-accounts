"""TRAE 会话/项目记忆继承（复制）。

TRAE 的 AI 会话存在 SQLCipher 4 加密库
  %APPDATA%/Trae CN/ModularData/ai-agent/database.db
里，按 project.user_id（账号 uid）归属。本模块参考 WorkBuddy 的 sync_tasks.py，
把账号 A 的会话（及其项目记忆）复制到账号 B 名下，支持「勾选会话」与「覆盖」。

设计哲学（与 WorkBuddy 一致）：
  - 复制不是转移：原账号数据一律不动。
  - 整库备份：改库前把加密库备份到保险库 backups/。
  - 幂等 ledger：同一会话已同步过默认跳过；覆盖模式软删旧副本再重拷。
  - 生成新 ID：project_id / biz_project_id / session_id 全部换新，避免与
    目标号已有数据冲突；关联表里所有 session_id 引用同步替换。
  - 逐会话提交：单条失败只回滚该条。

安全：
  - 改库必须在 TRAE 关闭状态下进行（否则 WAL/连接冲突）。
  - 密钥从 TRAE 进程内存提取（trae_db_key.py），提取一次后可复用。
  - 解密->SQLite改->重加密（trae_db_recrypt.py），已验证逐页互逆。

CLI:
  python trae_tasks.py list <uid> [--json]
  python trae_tasks.py sync <from_uid> <to_uid> [--ids s1,s2] [--overwrite] [--key file] [--json]
  python trae_tasks.py selftest [--json]
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import trae_db_recrypt as R  # noqa: E402
import trae_switch as T  # noqa: E402

DB = Path(os.environ.get("TRAE_DB_OVERRIDE") or (
    Path(os.environ.get("APPDATA", "")) / "Trae CN" / "ModularData" / "ai-agent" / "database.db"))
LEDGER = Path(os.environ.get("TRAE_LEDGER_OVERRIDE") or (T.TRAE_DIR / "task-sync-ledger.json"))
BACKUP_DIR = Path(os.environ.get("TRAE_BACKUP_OVERRIDE") or (T.TRAE_DIR / "backups"))


def _load_ledger() -> dict:
    if LEDGER.exists():
        try:
            return json.loads(LEDGER.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _save_ledger(d: dict) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")


def _get_key(key_file: str | None = None) -> bytes:
    """获取 enc_key：优先 key_file，否则从运行中的 TRAE 进程内存提取。"""
    if key_file and Path(key_file).is_file():
        return bytes.fromhex(json.loads(Path(key_file).read_text())["enc_key"])
    # 动态导入避免循环：trae_db_key 的 main 走命令行，这里直接调用其函数
    import trae_db_key as K
    with open(DB, "rb") as f:
        page1 = f.read(R.PAGE_SZ)
    salt_hex = page1[:R.SALT_SZ].hex()
    for pid, _mem in K.trae_pids():
        r = K.scan_pid(pid, page1, salt_hex)
        if r:
            return bytes.fromhex(r["enc_key"])
    raise RuntimeError("未能从 TRAE 进程内存提取数据库密钥（请确认 TRAE 正在运行）")


def _decrypt_to(src: Path, dst: Path, key: bytes) -> None:
    r = R.decrypt_db(src, dst, key)
    if not r.get("ok"):
        raise RuntimeError(r.get("error") or "解密失败")


def _backup() -> str:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    b = BACKUP_DIR / ("trae-db-%s.db" % time.strftime("%Y%m%d-%H%M%S"))
    shutil.copy2(str(DB), str(b))
    return str(b)


# 会话关联表：这些表通过 session_id 挂会话，复制时整行复制并替换 session_id
# （以及内部引用的 message_id/turn_id 等保持原值——它们是全局唯一 id，不与目标号冲突）
SESSION_TABLES = [
    "chat_session", "session_project", "chat_turn", "chat_message",
    "task", "history_v2", "history_todo_list", "agent_run",
    "fts_session_title", "fts_message_content", "message_delivery",
]


def resolve_uid(ref: str) -> str:
    """ref 可以是完整 uid 数字，也可以是保险库账号 id（trae-xxx）。"""
    if ref.isdigit():
        return ref
    try:
        vault = T.load_vault()
        acc = vault["accounts"].get(ref)
        if acc and acc.get("uid"):
            return str(acc["uid"])
    except Exception:
        pass
    return ref


def list_sessions(uid: str, key: bytes | None = None) -> dict:
    """列出某账号的项目与会话（只读，需解密库）。"""
    uid = resolve_uid(uid)
    key = key or _get_key()
    with tempfile.TemporaryDirectory() as td:
        plain = Path(td) / "plain.db"
        _decrypt_to(DB, plain, key)
        c = sqlite3.connect("file:" + str(plain) + "?mode=ro", uri=True)
        c.row_factory = sqlite3.Row
        # 该号的项目
        projects = {}
        for r in c.execute("select project_id,name,absolute_path,project_kind from project "
                           "where user_id=? and deleted_at is null", (uid,)):
            projects[r["project_id"]] = dict(r)
        # 会话经 session_project 关联到项目
        items = []
        for r in c.execute("select s.session_id,s.session_title,s.created_at,s.updated_at,"
                           "sp.project_id from chat_session s "
                           "join session_project sp on sp.session_id=s.session_id "
                           "where coalesce(s.deleted_at,0)=0 order by s.updated_at desc"):
            p = projects.get(r["project_id"])
            if not p:
                continue
            items.append({
                "session_id": r["session_id"], "id": r["session_id"],
                "title": r["session_title"] or "自动生成的标题",
                "group": p.get("name") or p.get("absolute_path") or "未分组",
                "project_id": r["project_id"], "project_name": p.get("name") or "",
                "project_path": p.get("absolute_path") or "",
                "created_at": r["created_at"], "updated_at": r["updated_at"],
                "updated_at_ms": (r["updated_at"] or 0) * 1000,
                "size": 0,
            })
        c.close()
    return {"ok": True, "uid": uid, "projects": len(projects), "sessions": items,
            "count": len(items)}


def sync_copy(from_uid: str, to_uid: str, selection: list[str] | None = None,
              overwrite: bool = False, key: bytes | None = None,
              progress=None) -> dict:
    """把 from_uid 的会话复制到 to_uid 名下。selection=None 表示全部。"""
    def note(*a):
        (progress or (lambda *x: None))(*a)

    from_uid, to_uid = resolve_uid(from_uid), resolve_uid(to_uid)
    if not from_uid or not to_uid or from_uid == to_uid:
        return {"ok": False, "error": "uid 缺失或相同，跳过同步"}
    key = key or _get_key()
    salt = DB.open("rb").read(R.SALT_SZ)
    ledger = _load_ledger()

    with tempfile.TemporaryDirectory() as td:
        plain = Path(td) / "plain.db"
        reenc = Path(td) / "reenc.db"
        _decrypt_to(DB, plain, key)
        c = sqlite3.connect(str(plain))
        c.row_factory = sqlite3.Row
        cur = c.cursor()

        # 目标会话列表：该号已有 session_id（用于幂等/覆盖判断）
        target_sessions = {r[0] for r in cur.execute(
            "select s.session_id from chat_session s "
            "join session_project sp on sp.session_id=s.session_id "
            "join project p on p.project_id=sp.project_id "
            "where p.user_id=? and coalesce(s.deleted_at,0)=0", (to_uid,))}

        # 源会话：经 project 归属 from_uid
        src_rows = list(cur.execute(
            "select distinct s.session_id, s.session_title, sp.project_id, p.name as pname "
            "from chat_session s join session_project sp on sp.session_id=s.session_id "
            "join project p on p.project_id=sp.project_id "
            "where p.user_id=? and coalesce(s.deleted_at,0)=0", (from_uid,)))
        if selection is not None:
            want = set(selection)
            src_rows = [r for r in src_rows if r["session_id"] in want]

        # 幂等过滤
        pending, skip_n, stale = [], 0, []
        for r in src_rows:
            k = "%s>%s:%s" % (from_uid, to_uid, r["session_id"])
            rec = ledger.get(k)
            if rec and not overwrite:
                skip_n += 1
            else:
                if rec and isinstance(rec.get("new_session_id"), str):
                    stale.append(rec["new_session_id"])
                pending.append(r)

        backup = _backup()
        note("已备份加密库 -> %s" % Path(backup).name)
        overwritten = 0
        if stale:
            now_ms = int(time.time() * 1000)
            # 软删旧副本会话（photo: 关联表保留，仅 chat_session 标记删除）
            for old in stale:
                cur.execute("update chat_session set deleted_at=? where session_id=? "
                            "and coalesce(deleted_at,0)=0", (now_ms, old))
            overwritten = len(stale)
            note("覆盖模式：已软删 %d 条旧副本" % overwritten)

        # 项目映射：源 project -> 目标 project（目标无同名则新建）
        target_projects = {r["name"]: r["project_id"] for r in cur.execute(
            "select project_id,name from project where user_id=? and deleted_at is null", (to_uid,))}
        proj_map: dict[str, str] = {}
        for r in pending:
            pid = r["project_id"]
            if pid in proj_map:
                continue
            prow = cur.execute("select * from project where project_id=?", (pid,)).fetchone()
            if not prow:
                continue
            pd = dict(prow)
            pname = pd.get("name") or ""
            if pname in target_projects:
                proj_map[pid] = target_projects[pname]
                continue
            npid = "p_" + uuid.uuid4().hex[:22]
            nbiz = "b_" + uuid.uuid4().hex[:22]
            pd.update(project_id=npid, biz_project_id=nbiz, user_id=to_uid,
                      id=None, last_active_at=int(time.time()))
            cols = [x for x in pd.keys() if x != "id"]
            cur.execute("insert into project(%s) values(%s)" % (",".join(cols), ",".join("?" * len(cols))),
                        [pd[x] for x in cols])
            target_projects[pname] = npid
            proj_map[pid] = npid
        c.commit()

        # 有 UNIQUE 约束 / 跨表引用的 ID 字段：复制时必须换新值并保持引用一致
        ID_FIELDS = {
            "session_id", "project_id", "message_id", "response_message_id",
            "reply_to_message_id", "user_message_id", "assistant_message_id",
            "sender_session_id", "turn_id", "task_id", "requirement_id",
            "history_v2_id", "agent_run_id", "parent_run_id", "agent_call_id",
            "history_id", "client_history_id", "conversation_id", "local_task_id",
            "todo_list_id", "worktree_id", "parent_session_id", "call_id",
        }
        def new_id(old: str) -> str:
            if not old:
                return old
            return "x_" + uuid.uuid4().hex[:22]

        ok_n, failed = 0, []
        for i, r in enumerate(pending, 1):
            sid = r["session_id"]
            try:
                nsid = "s_" + uuid.uuid4().hex[:22]
                id_map: dict[str, str] = {sid: nsid}
                for pid, npid in proj_map.items():
                    id_map[pid] = npid
                # 第一遍：收集该会话所有关联行里出现的 ID 原值，建立映射
                collected = {}
                for t in SESSION_TABLES:
                    try:
                        collected[t] = list(cur.execute('select * from "%s" where session_id=?' % t, (sid,)))
                    except sqlite3.Error:
                        collected[t] = []
                for rows in collected.values():
                    for row in rows:
                        for f in ID_FIELDS:
                            v = row[f] if f in row.keys() else None
                            if isinstance(v, str) and v and v not in id_map:
                                id_map[v] = new_id(v)
                # 第二遍：逐表复制，按映射替换所有 ID 字段
                for t, rows in collected.items():
                    for row in rows:
                        d = dict(row)
                        d.pop("id", None)  # 自增主键留空
                        for f in ID_FIELDS:
                            if f in d and isinstance(d[f], str) and d[f] in id_map:
                                d[f] = id_map[d[f]]
                        cols = list(d.keys())
                        cur.execute('insert into "%s"(%s) values(%s)'
                                    % (t, ",".join(cols), ",".join("?" * len(cols))),
                                    [d[x] for x in cols])
                ledger["%s>%s:%s" % (from_uid, to_uid, sid)] = {
                    "new_session_id": nsid, "at": int(time.time())}
                _save_ledger(ledger)
                c.commit()
                ok_n += 1
                note("(%d/%d) 已继承：%s" % (i, len(pending), (r["session_title"] or sid)[:24]))
            except Exception as e:  # noqa: BLE001
                c.rollback()
                failed.append({"id": sid, "error": "%s: %s" % (type(e).__name__, e)})
                note("(%d/%d) 失败：%s — %s" % (i, len(pending), sid[:8], e))

        c.close()
        # 重新加密写回（IV 由 salt+页码派生写入页内，SQLite 改库重排页也安全）
        result = R.encrypt_db(plain, reenc, key, salt)
        if not result.get("ok"):
            return {"ok": False, "error": result.get("error")}
        if reenc.stat().st_size < DB.stat().st_size:
            return {"ok": False, "error": "重加密后文件变小，拒绝写回（安全检查）"}
        # 原子替换：先写临时文件到同目录再 os.replace
        tmp = DB.with_suffix(".db.wbtmp")
        shutil.copy2(str(reenc), str(tmp))
        os.replace(str(tmp), str(DB))
        # 关键：删除旧 WAL/SHM。WAL 里的页属于旧加密上下文（旧 IV），
        # 若重启后 SQLite 重放会与新主库冲突/损坏。TRAE 已关闭，安全删除。
        for suffix in ("-wal", "-shm"):
            w = Path(str(DB) + suffix)
            if w.exists():
                try:
                    w.unlink()
                except OSError:
                    pass

    return {"ok": True, "sessions": ok_n, "skipped": skip_n, "failed": failed,
            "overwritten": overwritten, "backup": backup,
            "note": "已复制 %d 个会话到目标号；原账号数据未改动" % ok_n}


def main():
    argv = sys.argv[1:]
    args, opts = [], {}
    pending = None
    for a in argv:
        if a.startswith("--"):
            pending = a[2:]
            opts[pending] = True
        elif pending:
            opts[pending] = a
            pending = None
        else:
            args.append(a)
    cmd = args[0] if args else ""
    as_json = bool(opts.get("json"))
    try:
        if cmd == "list" and len(args) >= 2:
            r = list_sessions(args[1])
        elif cmd == "sync" and len(args) >= 3:
            sel = None
            if opts.get("ids"):
                sel = [x for x in opts["ids"].split(",") if x]
            r = sync_copy(args[1], args[2], selection=sel,
                          overwrite=bool(opts.get("overwrite")),
                          key_file=opts.get("key"))
        else:
            r = {"ok": False, "error": "用法: list <uid> | sync <from> <to> [--ids a,b] [--overwrite]"}
    except Exception as e:  # noqa: BLE001
        r = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
    if as_json:
        print(json.dumps(r, ensure_ascii=False))
    else:
        print(json.dumps(r, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
