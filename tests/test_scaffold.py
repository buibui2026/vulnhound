import vulnhound.contracts  # noqa: F401  包可导入即脚手架成立


def test_packages_importable():
    from vulnhound import (
        api,  # noqa: F401
        auth,  # noqa: F401
        orchestrator,  # noqa: F401
        service,  # noqa: F401
        store,  # noqa: F401
    )
