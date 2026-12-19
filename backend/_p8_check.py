import sys
sys.path.insert(0, ".")

import scanner.web.web_scanner_orchestrator as orch  # noqa: E402
import server.routes.admin  # noqa: E402
import server.routes.health  # noqa: E402

print("imports OK")
print("endpoint_objects helper:", hasattr(orch.WebVulnerabilityScanner, "_endpoint_objects"))
print("legacy bad call remains:",
      "test_endpoint_injection" in open("scanner/web/web_scanner_orchestrator.py", encoding="utf-8").read())
routes = [r.path for r in __import__("server.main", fromlist=["app"]).app.routes]
print("health paths:", [p for p in routes if "health" in p])
