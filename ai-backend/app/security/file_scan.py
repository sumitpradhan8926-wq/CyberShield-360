from __future__ import annotations

import asyncio
import codecs
import hashlib
import os
import re
import subprocess
import struct
import tempfile
import zlib
from pathlib import Path

from fastapi import HTTPException, UploadFile

from app.config import settings
from app.core.upload_limits import temp_root_is_outside_frontend

UPLOAD_CHUNK_SIZE = 64 * 1024
CLAMAV_TIMEOUT_SECONDS = 30
MAX_PNG_CHUNKS = 10_000
HIGH_RISK_EXTENSIONS = {
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".elf",
    ".exe",
    ".js",
    ".ps1",
    ".scr",
    ".sh",
    ".vbs",
}
SUSPICIOUS_FILENAME_TERMS = (
    "virus",
    "malware",
    "trojan",
    "ransomware",
    "keylogger",
)
EXPECTED_EXTENSIONS = {
    "text/plain": {
        ".bat",
        ".cmd",
        ".conf",
        ".csv",
        ".htm",
        ".html",
        ".ini",
        ".js",
        ".json",
        ".log",
        ".md",
        ".py",
        ".ps1",
        ".sh",
        ".text",
        ".toml",
        ".txt",
        ".vbs",
        ".xml",
        ".yaml",
        ".yml",
    },
    "application/pdf": {".pdf"},
    "image/png": {".png"},
    "image/jpeg": {".jpeg", ".jpg"},
    "image/gif": {".gif"},
    "image/bmp": {".bmp"},
    "application/vnd.microsoft.portable-executable": {
        ".com",
        ".dll",
        ".exe",
        ".scr",
    },
    "application/x-elf": {".elf", ".so"},
}
KNOWN_EXTENSIONS = set().union(*EXPECTED_EXTENSIONS.values())
TEXTUAL_MIME_TYPES = {
    "application/javascript",
    "application/json",
    "application/xml",
    "application/x-python-code",
}


def sanitize_filename(filename: str | None) -> str:
    basename = (filename or "uploaded-file").replace("\\", "/").rsplit("/", 1)[-1]
    normalized = re.sub(r"[^A-Za-z0-9._-]+", "_", basename).strip("._")
    return (normalized[:255] or "uploaded-file")


def _invalid_file(message: str) -> None:
    raise HTTPException(status_code=422, detail=message)


def _validate_png(path: Path, size: int) -> None:
    with path.open("rb") as source:
        source.seek(8)
        offset = 8
        chunk_count = 0
        has_header = False
        has_image_data = False
        has_end = False

        while offset < size:
            chunk_count += 1
            if chunk_count > MAX_PNG_CHUNKS or size - offset < 12:
                _invalid_file("Malformed PNG file.")

            length_bytes = source.read(4)
            chunk_type = source.read(4)
            if len(length_bytes) != 4 or len(chunk_type) != 4:
                _invalid_file("Malformed PNG file.")
            chunk_length = int.from_bytes(length_bytes, "big")
            if chunk_length > size - offset - 12:
                _invalid_file("Malformed PNG file.")

            if chunk_count == 1 and (chunk_type != b"IHDR" or chunk_length != 13):
                _invalid_file("Malformed PNG file.")
            if chunk_count > 1 and chunk_type == b"IHDR":
                _invalid_file("Malformed PNG file.")

            crc = zlib.crc32(chunk_type)
            remaining = chunk_length
            header_data = bytearray()
            while remaining:
                chunk = source.read(min(remaining, UPLOAD_CHUNK_SIZE))
                if not chunk:
                    _invalid_file("Malformed PNG file.")
                crc = zlib.crc32(chunk, crc)
                if chunk_type == b"IHDR":
                    header_data.extend(chunk)
                remaining -= len(chunk)

            expected_crc = source.read(4)
            if len(expected_crc) != 4 or crc != int.from_bytes(expected_crc, "big"):
                _invalid_file("Malformed PNG file.")

            offset += 12 + chunk_length
            if chunk_type == b"IHDR":
                (
                    width,
                    height,
                    bit_depth,
                    color_type,
                    compression,
                    filter_method,
                    interlace,
                ) = struct.unpack(">IIBBBBB", header_data)
                valid_bit_depths = {
                    0: {1, 2, 4, 8, 16},
                    2: {8, 16},
                    3: {1, 2, 4, 8},
                    4: {8, 16},
                    6: {8, 16},
                }
                if (
                    width == 0
                    or height == 0
                    or bit_depth not in valid_bit_depths.get(color_type, set())
                    or compression != 0
                    or filter_method != 0
                    or interlace not in {0, 1}
                ):
                    _invalid_file("Malformed PNG file.")
                has_header = True
            elif chunk_type == b"IDAT":
                has_image_data = True
            elif chunk_type == b"IEND":
                if (
                    chunk_length != 0
                    or not has_header
                    or not has_image_data
                    or offset != size
                ):
                    _invalid_file("Malformed PNG file.")
                has_end = True
                break

        if not has_header or not has_image_data or not has_end:
            _invalid_file("Malformed PNG file.")


def _is_utf8_text(path: Path) -> bool:
    decoder = codecs.getincrementaldecoder("utf-8-sig")()
    with path.open("rb") as source:
        while chunk := source.read(UPLOAD_CHUNK_SIZE):
            try:
                text = decoder.decode(chunk)
            except UnicodeDecodeError:
                return False
            if any(
                (ord(character) < 32 and character not in "\t\n\r\f")
                or ord(character) == 127
                for character in text
            ):
                return False
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            return False
    return True


def detect_content_type(path: Path, size: int) -> str:
    with path.open("rb") as source:
        header = source.read(16)

    if header.startswith(b"%PDF-"):
        with path.open("rb") as source:
            source.seek(max(0, size - 1024))
            if size < 12 or b"%%EOF" not in source.read():
                _invalid_file("Malformed PDF file.")
        return "application/pdf"

    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        _validate_png(path, size)
        return "image/png"

    if header.startswith(b"\xff\xd8\xff"):
        with path.open("rb") as source:
            source.seek(-2, os.SEEK_END)
            if size < 4 or source.read(2) != b"\xff\xd9":
                _invalid_file("Malformed JPEG file.")
        return "image/jpeg"

    if header.startswith((b"GIF87a", b"GIF89a")):
        with path.open("rb") as source:
            source.seek(-1, os.SEEK_END)
            if size < 14 or source.read(1) != b";":
                _invalid_file("Malformed GIF file.")
        return "image/gif"

    if header.startswith(b"BM"):
        with path.open("rb") as source:
            bitmap_header = source.read(14)
            if len(bitmap_header) != 14:
                _invalid_file("Malformed BMP file.")
            declared_size = int.from_bytes(bitmap_header[2:6], "little")
            pixel_offset = int.from_bytes(bitmap_header[10:14], "little")
            if declared_size != size or pixel_offset < 14 or pixel_offset >= size:
                _invalid_file("Malformed BMP file.")
        return "image/bmp"

    if header.startswith(b"MZ"):
        with path.open("rb") as source:
            if size < 64:
                _invalid_file("Malformed Windows executable file.")
            source.seek(60)
            pe_offset_bytes = source.read(4)
            if len(pe_offset_bytes) != 4:
                _invalid_file("Malformed Windows executable file.")
            pe_offset = int.from_bytes(pe_offset_bytes, "little")
            if pe_offset > size - 4:
                _invalid_file("Malformed Windows executable file.")
            source.seek(pe_offset)
            if source.read(4) != b"PE\0\0":
                _invalid_file("Malformed Windows executable file.")
        return "application/vnd.microsoft.portable-executable"

    if header.startswith(b"\x7fELF"):
        if (
            size < 20
            or len(header) < 16
            or header[4] not in {1, 2}
            or header[5] not in {1, 2}
        ):
            _invalid_file("Malformed ELF executable file.")
        return "application/x-elf"

    if _is_utf8_text(path):
        return "text/plain"

    raise HTTPException(
        status_code=415,
        detail=(
            "Unsupported file content. Supported content includes UTF-8 text, PDF, "
            "PNG, JPEG, GIF, BMP, Windows PE, and ELF files."
        ),
    )


def _normalize_mime_type(mime_type: str | None) -> str | None:
    normalized = (mime_type or "").split(";", 1)[0].strip().lower()
    aliases = {
        "image/jpg": "image/jpeg",
        "application/x-msdownload": "application/vnd.microsoft.portable-executable",
        "application/x-dosexec": "application/vnd.microsoft.portable-executable",
        "application/x-executable": "application/x-elf",
    }
    return aliases.get(normalized, normalized) or None


def _add_finding(
    findings: list[dict],
    code: str,
    title: str,
    description: str,
    score: int,
) -> None:
    findings.append(
        {
            "code": code,
            "title": title,
            "description": description,
            "score": score,
            "severity": "high" if score >= 30 else "medium" if score >= 15 else "low",
        }
    )


def _build_validation_findings(
    filename: str,
    detected_mime_type: str,
    declared_mime_type: str | None,
) -> list[dict]:
    findings: list[dict] = []
    extension = Path(filename).suffix.lower()
    expected_extensions = EXPECTED_EXTENSIONS[detected_mime_type]
    if extension and extension not in expected_extensions:
        _add_finding(
            findings,
            "extension_mismatch",
            "Filename extension does not match file content",
            f"The {extension} extension does not match the detected {detected_mime_type} content.",
            35,
        )

    declared = _normalize_mime_type(declared_mime_type)
    if declared and declared != "application/octet-stream":
        is_compatible_text = (
            detected_mime_type == "text/plain"
            and (declared.startswith("text/") or declared in TEXTUAL_MIME_TYPES)
        )
        if declared != detected_mime_type and not is_compatible_text:
            _add_finding(
                findings,
                "mime_mismatch",
                "Declared MIME type does not match file content",
                f"The upload declared {declared}, but the detected content is {detected_mime_type}.",
                35,
            )
    return findings


def _build_heuristic_findings(filename: str, validation_findings: list[dict]) -> list[dict]:
    findings = list(validation_findings)
    extension = Path(filename).suffix.lower()
    if extension in HIGH_RISK_EXTENSIONS:
        _add_finding(
            findings,
            "high_risk_file_type",
            "Executable or script file type",
            f"The {extension} extension can represent executable or script content; this is a heuristic indicator, not proof of malware.",
            30,
        )

    lowered_filename = filename.lower()
    if any(term in lowered_filename for term in SUSPICIOUS_FILENAME_TERMS):
        _add_finding(
            findings,
            "suspicious_filename",
            "Suspicious filename keyword",
            "The filename contains a malware-related keyword. Filenames are user-controlled and this is not a malware signature.",
            15,
        )

    stem = Path(filename).stem
    if Path(stem).suffix.lower() in KNOWN_EXTENSIONS and extension:
        _add_finding(
            findings,
            "double_extension",
            "Multiple file extensions",
            "The filename has a second known extension before its final extension, which can obscure its apparent file type.",
            25,
        )
    return findings


def _run_clamav(executable: Path, database: Path, path: Path) -> dict:
    try:
        result = subprocess.run(
            [
                str(executable),
                "--no-summary",
                "--stdout",
                f"--database={database}",
                str(path),
            ],
            capture_output=True,
            text=True,
            timeout=CLAMAV_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "engine": "ClamAV",
            "status": "timeout",
            "message": f"The ClamAV scan exceeded its {CLAMAV_TIMEOUT_SECONDS}-second time limit.",
        }
    except (OSError, ValueError, NotImplementedError):
        return {
            "engine": "ClamAV",
            "status": "error",
            "message": "ClamAV could not be started.",
        }

    if result.returncode == 0:
        return {
            "engine": "ClamAV",
            "status": "clean",
            "message": "ClamAV found no known malware signatures; this is not a guarantee of safety.",
        }
    if result.returncode == 1:
        return {
            "engine": "ClamAV",
            "status": "malicious",
            "message": "ClamAV reported a malware signature.",
        }
    return {
        "engine": "ClamAV",
        "status": "error",
        "message": "ClamAV returned an error and did not provide a verdict.",
    }


async def scan_with_clamav(path: Path) -> dict:
    executable_value = settings.clamav_executable_path
    if not executable_value:
        return {
            "engine": None,
            "status": "not_configured",
            "message": "The ClamAV executable path is not configured.",
        }

    executable = Path(executable_value).expanduser()
    if not executable.is_file():
        return {
            "engine": None,
            "status": "not_configured",
            "message": "The configured ClamAV executable was not found.",
        }

    database_value = settings.clamav_database_path
    if not database_value:
        return {
            "engine": "ClamAV",
            "status": "error",
            "message": "The ClamAV virus database path is not configured.",
        }
    database = Path(database_value).expanduser()
    if not database.is_dir():
        return {
            "engine": "ClamAV",
            "status": "error",
            "message": "The configured ClamAV virus database directory was not found.",
        }

    return await asyncio.to_thread(_run_clamav, executable, database, path)


def _risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 35:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _create_private_temp_directory() -> tempfile.TemporaryDirectory:
    temp_root = Path(tempfile.gettempdir()).resolve()
    if not temp_root_is_outside_frontend(temp_root):
        raise RuntimeError("The configured temporary directory is inside the frontend tree.")
    return tempfile.TemporaryDirectory(
        prefix="cybershield-file-scan-",
        dir=temp_root,
    )


def _recommendations(status: str, scanner_status: str, risk_score: int) -> list[str]:
    if status == "MALICIOUS":
        return ["Do not open or execute this file. Quarantine or delete it according to your security policy."]
    if scanner_status == "not_configured":
        recommendations = [
            "No antivirus engine is configured; the result remains UNKNOWN.",
        ]
        if risk_score:
            recommendations.append(
                "Review the heuristic findings and verify the file through a trusted source before opening it."
            )
        else:
            recommendations.append(
                "The absence of heuristic findings is not proof that the file is safe."
            )
        return recommendations
    if scanner_status == "error":
        return [
            "The antivirus scan did not complete; the result remains UNKNOWN.",
            "Retry after the scanner is available, and do not open the file based on this result.",
        ]
    if scanner_status == "timeout":
        return [
            "The antivirus scan exceeded its time limit; the result remains UNKNOWN.",
            "Retry after confirming the scanner and database are healthy, and do not open the file based on this result.",
        ]
    if risk_score:
        return ["Review the findings and verify the file through a trusted source before opening it."]
    return [
        "ClamAV found no known malware signatures; this does not guarantee the file is safe.",
        "Only open files from sources you trust.",
    ]


async def analyze_uploaded_file(upload: UploadFile, max_bytes: int) -> dict:
    temporary_directory: tempfile.TemporaryDirectory | None = None
    try:
        if max_bytes <= 0:
            raise RuntimeError("The configured file upload limit must be positive.")
        temporary_directory = _create_private_temp_directory()
        filename = sanitize_filename(upload.filename)
        path = Path(temporary_directory.name) / "uploaded-content"
        digest = hashlib.sha256()
        file_size = 0

        with path.open("xb") as destination:
            while chunk := await upload.read(UPLOAD_CHUNK_SIZE):
                file_size += len(chunk)
                if file_size > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds the configured {max_bytes}-byte upload limit.",
                    )
                digest.update(chunk)
                destination.write(chunk)

        if file_size == 0:
            raise HTTPException(status_code=400, detail="Empty files cannot be scanned.")

        detected_mime_type = detect_content_type(path, file_size)
        declared_mime_type = (upload.content_type or "").strip()[:255] or None
        validation_findings = _build_validation_findings(
            filename,
            detected_mime_type,
            declared_mime_type,
        )
        findings = _build_heuristic_findings(filename, validation_findings)
        risk_score = min(100, sum(finding["score"] for finding in findings))
        malware_scan = await scan_with_clamav(path)

        if malware_scan["status"] == "malicious":
            status = "MALICIOUS"
            _add_finding(
                findings,
                "malware_signature",
                "Malware signature reported",
                malware_scan["message"],
                100,
            )
            risk_score = 100
        elif malware_scan["status"] in {"not_configured", "error", "timeout"}:
            status = "UNKNOWN"
        elif risk_score:
            status = "SUSPICIOUS"
        else:
            status = "CLEAN"

        if status == "MALICIOUS":
            summary = "Configured antivirus reported a malware signature. Do not open or execute this file."
        elif status == "SUSPICIOUS":
            summary = "Heuristic indicators were found; this is not a malware verdict."
        elif status == "CLEAN":
            summary = "ClamAV found no known signatures; this is not a guarantee that the file is safe."
        else:
            summary = "No conclusive antivirus verdict is available; the file status remains UNKNOWN."

        return {
            "status": status,
            "risk_score": risk_score,
            "risk_level": _risk_level(risk_score),
            "summary": summary,
            "file": {
                "file_name": filename,
                "size_bytes": file_size,
                "extension": Path(filename).suffix.lower() or None,
                "declared_mime_type": declared_mime_type,
                "detected_mime_type": detected_mime_type,
            },
            "sha256": digest.hexdigest(),
            "validation": {
                "valid": True,
                "message": "File content matched a supported signature or valid UTF-8 text.",
                "findings": validation_findings,
            },
            "malware_scan": malware_scan,
            "findings": findings,
            "recommendations": _recommendations(
                status,
                malware_scan["status"],
                risk_score,
            ),
        }
    finally:
        try:
            await upload.close()
        finally:
            if temporary_directory is not None:
                temporary_directory.cleanup()
