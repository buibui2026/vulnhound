# DVWA 靶场

```bash
make lab-up     # 起容器 + 等待就绪 + 幂等初始化数据库（lab/init-db.sh）
make lab-down
make lab-logs
```

- 靶场凭据 admin/password（`lab/init-db.sh` 与 M3 集成测试的同名默认值），可用
  `VH_LAB_USER` / `VH_LAB_PASS` 覆盖。
- 登录态扫描（M3）需在 env 提供凭据：`VH_LAB_USER=admin VH_LAB_PASS=password`；
  缺席时管线回退匿名扫描（M1 行为）。
- `lab-up` 已自动建库（凭据自检失败时经 setup.php 重置），无需再手点
  "Create / Reset Database"。

验收：`make lab-up && VH_LAB=1 uv run pytest tests/integration -v`
（M3 全量 7/7 检测项需再加 `VH_LAB_USER=admin VH_LAB_PASS=password`）。

