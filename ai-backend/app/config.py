import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

_BACKEND_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=_BACKEND_ENV_FILE)


@dataclass
class Settings:
    app_name: str = "CyberShield 360"
    env: str = "development"
    debug: bool = False
    log_level: str = "INFO"
    api_prefix: str = "/api/v1"
    frontend_origin: str = "http://localhost:5173"
    allowed_origins: list[str] = field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )
    gemini_api_key: str | None = None
    database_url: str | None = None
    jwt_secret_key: str | None = None
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 15
    refresh_token_expiration_days: int = 7
    login_rate_limit: int = 10
    login_identifier_rate_limit: int = 5
    login_rate_window_seconds: int = 60
    registration_rate_limit: int = 5
    registration_identifier_rate_limit: int = 3
    registration_global_rate_limit: int = 300
    registration_rate_window_seconds: int = 3600
    file_scan_rate_limit: int = 5
    file_scan_rate_window_seconds: int = 60
    file_scan_max_concurrency: int = 2
    max_scan_history: int = 100
    scan_history_retention_enabled: bool = True
    max_file_upload_bytes: int = 10 * 1024 * 1024
    trusted_email_authserv_ids: list[str] = field(default_factory=list)
    clamav_executable_path: str | None = r"C:\Program Files\ClamAV\clamscan.exe"
    clamav_database_path: str | None = r"C:\ProgramData\ClamAV\Database"
    allowed_scan_hosts: list[str] = field(default_factory=list)
    port_scanner_local_test_mode: bool = False
    ai_max_input_length: int = 5000
    ai_max_output_tokens: int = 512
    ai_provider_timeout_seconds: float = 20.0
    ai_rate_limit: int = 10
    ai_rate_window_seconds: int = 60
    ai_max_concurrency: int = 3

    @classmethod
    def from_env(cls) -> "Settings":
        allowed_origins_raw = os.getenv("ALLOWED_ORIGINS")
        if allowed_origins_raw:
            origins = [origin.strip() for origin in allowed_origins_raw.split(",") if origin.strip()]
        else:
            origins = [
                "http://localhost:5173",
                "http://127.0.0.1:5173",
            ]

        frontend_origin = os.getenv("FRONTEND_ORIGIN", origins[0])

        scan_hosts_raw = os.getenv("ALLOWED_SCAN_HOSTS")
        if scan_hosts_raw:
            allowed_scan_hosts = [host.strip() for host in scan_hosts_raw.split(",") if host.strip()]
        else:
            allowed_scan_hosts = []

        max_file_upload_bytes = int(
            os.getenv("MAX_FILE_UPLOAD_BYTES", str(10 * 1024 * 1024))
        )
        if max_file_upload_bytes <= 0:
            raise ValueError("MAX_FILE_UPLOAD_BYTES must be a positive integer.")

        login_rate_limit = int(os.getenv("LOGIN_RATE_LIMIT", "10"))
        login_identifier_rate_limit = int(
            os.getenv("LOGIN_IDENTIFIER_RATE_LIMIT", "5")
        )
        login_rate_window_seconds = int(
            os.getenv("LOGIN_RATE_WINDOW_SECONDS", "60")
        )
        registration_rate_limit = int(os.getenv("REGISTRATION_RATE_LIMIT", "5"))
        registration_identifier_rate_limit = int(
            os.getenv("REGISTRATION_IDENTIFIER_RATE_LIMIT", "3")
        )
        registration_global_rate_limit = int(
            os.getenv("REGISTRATION_GLOBAL_RATE_LIMIT", "300")
        )
        registration_rate_window_seconds = int(
            os.getenv("REGISTRATION_RATE_WINDOW_SECONDS", "3600")
        )
        file_scan_rate_limit = int(os.getenv("FILE_SCAN_RATE_LIMIT", "5"))
        file_scan_rate_window_seconds = int(
            os.getenv("FILE_SCAN_RATE_WINDOW_SECONDS", "60")
        )
        file_scan_max_concurrency = int(
            os.getenv("FILE_SCAN_MAX_CONCURRENCY", "2")
        )
        for setting_name, setting_value in (
            ("LOGIN_RATE_LIMIT", login_rate_limit),
            ("LOGIN_IDENTIFIER_RATE_LIMIT", login_identifier_rate_limit),
            ("LOGIN_RATE_WINDOW_SECONDS", login_rate_window_seconds),
            ("REGISTRATION_RATE_LIMIT", registration_rate_limit),
            ("REGISTRATION_IDENTIFIER_RATE_LIMIT", registration_identifier_rate_limit),
            ("REGISTRATION_GLOBAL_RATE_LIMIT", registration_global_rate_limit),
            ("REGISTRATION_RATE_WINDOW_SECONDS", registration_rate_window_seconds),
            ("FILE_SCAN_RATE_LIMIT", file_scan_rate_limit),
            ("FILE_SCAN_RATE_WINDOW_SECONDS", file_scan_rate_window_seconds),
            ("FILE_SCAN_MAX_CONCURRENCY", file_scan_max_concurrency),
        ):
            if setting_value <= 0:
                raise ValueError(f"{setting_name} must be a positive integer.")

        max_scan_history = int(os.getenv("MAX_SCAN_HISTORY", "100"))
        if max_scan_history <= 0:
            raise ValueError("MAX_SCAN_HISTORY must be a positive integer.")

        trusted_email_authserv_ids = [
            authserv_id.strip()
            for authserv_id in os.getenv("TRUSTED_EMAIL_AUTHSERV_IDS", "").split(",")
            if authserv_id.strip()
        ]
        clamav_executable_path = (
            os.getenv(
                "CLAMAV_EXECUTABLE_PATH",
                r"C:\Program Files\ClamAV\clamscan.exe",
            ).strip()
            or None
        )
        clamav_database_path = (
            os.getenv(
                "CLAMAV_DATABASE_PATH",
                r"C:\ProgramData\ClamAV\Database",
            ).strip()
            or None
        )
        ai_max_input_length = int(os.getenv("AI_MAX_INPUT_LENGTH", "5000"))
        ai_max_output_tokens = int(os.getenv("AI_MAX_OUTPUT_TOKENS", "512"))
        ai_provider_timeout_seconds = float(
            os.getenv("AI_PROVIDER_TIMEOUT_SECONDS", "20")
        )
        ai_rate_limit = int(os.getenv("AI_RATE_LIMIT", "10"))
        ai_rate_window_seconds = int(os.getenv("AI_RATE_WINDOW_SECONDS", "60"))
        ai_max_concurrency = int(
            os.getenv("AI_MAX_CONCURRENT_REQUESTS", "3")
        )
        if ai_max_input_length <= 0:
            raise ValueError("AI_MAX_INPUT_LENGTH must be a positive integer.")
        if ai_max_output_tokens <= 0:
            raise ValueError("AI_MAX_OUTPUT_TOKENS must be a positive integer.")
        if ai_provider_timeout_seconds <= 0:
            raise ValueError("AI_PROVIDER_TIMEOUT_SECONDS must be positive.")
        if ai_rate_limit <= 0:
            raise ValueError("AI_RATE_LIMIT must be a positive integer.")
        if ai_rate_window_seconds <= 0:
            raise ValueError("AI_RATE_WINDOW_SECONDS must be a positive integer.")
        if ai_max_concurrency <= 0:
            raise ValueError("AI_MAX_CONCURRENT_REQUESTS must be a positive integer.")

        return cls(
            app_name=os.getenv("APP_NAME", "CyberShield 360"),
            env=os.getenv("APP_ENV", "development").strip().lower(),
            debug=os.getenv("DEBUG", "false").strip().lower() == "true",
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            frontend_origin=frontend_origin,
            allowed_origins=origins,
            gemini_api_key=os.getenv("GEMINI_API_KEY"),
            database_url=os.getenv("DATABASE_URL"),
            jwt_secret_key=os.getenv("JWT_SECRET_KEY"),
            jwt_algorithm=os.getenv("JWT_ALGORITHM", "HS256"),
            jwt_expiration_minutes=int(os.getenv("JWT_EXPIRATION_MINUTES", "15")),
            refresh_token_expiration_days=int(os.getenv("REFRESH_TOKEN_EXPIRATION_DAYS", "7")),
            login_rate_limit=login_rate_limit,
            login_identifier_rate_limit=login_identifier_rate_limit,
            login_rate_window_seconds=login_rate_window_seconds,
            registration_rate_limit=registration_rate_limit,
            registration_identifier_rate_limit=registration_identifier_rate_limit,
            registration_global_rate_limit=registration_global_rate_limit,
            registration_rate_window_seconds=registration_rate_window_seconds,
            file_scan_rate_limit=file_scan_rate_limit,
            file_scan_rate_window_seconds=file_scan_rate_window_seconds,
            file_scan_max_concurrency=file_scan_max_concurrency,
            max_scan_history=max_scan_history,
            scan_history_retention_enabled=(
                os.getenv("SCAN_HISTORY_RETENTION_ENABLED", "true").strip().lower()
                == "true"
            ),
            max_file_upload_bytes=max_file_upload_bytes,
            trusted_email_authserv_ids=trusted_email_authserv_ids,
            clamav_executable_path=clamav_executable_path,
            clamav_database_path=clamav_database_path,
            allowed_scan_hosts=allowed_scan_hosts,
            port_scanner_local_test_mode=(
                os.getenv("PORT_SCANNER_LOCAL_TEST_MODE", "false").strip().lower()
                == "true"
            ),
            ai_max_input_length=ai_max_input_length,
            ai_max_output_tokens=ai_max_output_tokens,
            ai_provider_timeout_seconds=ai_provider_timeout_seconds,
            ai_rate_limit=ai_rate_limit,
            ai_rate_window_seconds=ai_rate_window_seconds,
            ai_max_concurrency=ai_max_concurrency,
        )


settings = Settings.from_env()
