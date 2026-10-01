"""会话装配（会话系独占领地）：env 凭据 → LoginConfig + 登录态爬取守护。

M3：登录凭据 VH_LAB_USER/VH_LAB_PASS 只进内存 LoginConfig，不落库。
语义迁移记录（Task 7）：logout 排除原在 pipeline 构造器（编排层逐分支特判），
实属装配关注点——登录凭据与爬取策略同源装配，迁到本 wiring；编排层零特判。
"""

import os

from vulnhound.engine.crawler import CrawlConfig
from vulnhound.engine.login import LoginConfig


def login_from_env() -> LoginConfig | None:
    """两个凭据 env 都在才启用登录态扫描；缺席 = 匿名（M1 行为不变）。"""
    user = os.environ.get("VH_LAB_USER")
    password = os.environ.get("VH_LAB_PASS")
    if user and password:
        return LoginConfig(username=user, password=password)
    return None


def crawl_config_with_logout_guard(cfg: CrawlConfig,
                                   login: LoginConfig | None) -> CrawlConfig:
    """登录态爬取必须避开会话杀伤链接（DVWA 的 logout.php 一击致命）。

    匿名扫描原样返回；已含 logout 排除则幂等不叠加。"""
    if login is None or "logout" in cfg.exclude_paths:
        return cfg
    return CrawlConfig(max_depth=cfg.max_depth, max_pages=cfg.max_pages,
                       exclude_paths=(*cfg.exclude_paths, "logout"))
