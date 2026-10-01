# DVWA 靶场

```bash
make lab-up     # 起容器并等待 http://localhost:8080/login.php 就绪
make lab-down
make lab-logs
```

首次访问 http://localhost:8080/login.php（admin/password），点 "Create / Reset Database" 初始化。
M0 验收：`VH_LAB=1 uv run pytest tests/integration -v`。
