# DVWA 靶场

```bash
make lab-up     # 起容器 + 等待就绪 + 幂等初始化数据库（lab/init-db.sh）
make lab-down
make lab-logs
```

- 靶场凭据 admin/password（`lab/init-db.sh` 与 M3 集成测试的同名默认值），可用
  `VH_LAB_USER` / `VH_LAB_PASS` 覆盖。
- `VH_LAB_USER/PASS` 是 **host 级配置**：一旦设置，**所有**扫描都走登录态
  （请求量与时长大增，M0/M1/M5 匿名竖切测试会因此超时）。需要登录态的测试
  （M3）自带同名默认值，无需外部设置。
- `make lab-up` 已自动建库（凭据自检失败时经 setup.php 重置），无需再手点
  "Create / Reset Database"。

验收：`make lab-up && VH_LAB=1 uv run pytest tests/integration -v`

