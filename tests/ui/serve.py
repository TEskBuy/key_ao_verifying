"""Servidor de teste para a interface do painel: providers simulados, dados em /tmp. Uso: ver tests/ui/run.sh"""
import os
import shutil
import sys
from pathlib import Path

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.providers import Providers  # noqa: E402
from app.providers.registry import OfficialRegistry, SandboxRegistry  # noqa: E402
from tests.conftest import Fakes  # noqa: E402

shutil.rmtree("/tmp/kyc-ui", ignore_errors=True)
f = Fakes()
f.face = 0.30  # forca REVIEW_REQUIRED para haver casos a rever
s = Settings(require_mfa=os.environ.get("MFA") == "1", database_url="sqlite:////tmp/kyc-ui.db", master_key="m" * 40, admin_key="admin-key-for-tests",
             storage_dir="/tmp/kyc-ui/assets")
uvicorn.run(create_app(s, Providers(f, f, f, SandboxRegistry(), OfficialRegistry(), f)), port=8765, log_level="warning")
