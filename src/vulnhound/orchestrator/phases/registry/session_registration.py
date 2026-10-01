"""会话系（M3 系领地）注册：RECON 相位登录钩子。只许本系改此文件。"""
RECON_HOOKS = [
    "vulnhound.orchestrator.phases.recon.login_hook",  # 函数名，recon 逐个调用
]
