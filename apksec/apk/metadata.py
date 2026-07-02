from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree

from apksec.models.scan import APKMetadata, ComponentInfo

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def android_attr(name: str) -> str:
    return f"{{{ANDROID_NS}}}{name}"


def _bool_attr(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.lower() == "true"


def _manifest_path(apktool_dir: Path, extracted_dir: Path) -> Path | None:
    decoded = apktool_dir / "AndroidManifest.xml"
    if decoded.exists():
        return decoded
    raw = extracted_dir / "AndroidManifest.xml"
    if raw.exists():
        return raw
    return None


def _parse_xml(path: Path) -> ElementTree.Element | None:
    try:
        return ElementTree.parse(path).getroot()
    except ElementTree.ParseError:
        return None
    except OSError:
        return None


def extract_metadata(
    apk_path: Path,
    extracted_dir: Path,
    apktool_dir: Path,
    sha256: str,
    md5: str,
    size_bytes: int,
    files_count: int,
) -> APKMetadata:
    metadata = APKMetadata(
        sha256=sha256,
        md5=md5,
        size_bytes=size_bytes,
        files_count=files_count,
    )
    metadata.native_libraries = _native_libraries(extracted_dir)
    metadata.certificates = []

    manifest = _manifest_path(apktool_dir, extracted_dir)
    if manifest:
        parsed = _parse_xml(manifest)
        if parsed is not None:
            _populate_from_manifest(metadata, parsed, str(manifest))

    if not metadata.package_name:
        _populate_from_androguard(metadata, apk_path)

    return metadata


def _populate_from_manifest(metadata: APKMetadata, root: ElementTree.Element, path: str) -> None:
    metadata.package_name = root.attrib.get("package", "")
    metadata.version_name = root.attrib.get(android_attr("versionName"), "")
    metadata.version_code = root.attrib.get(android_attr("versionCode"), "")
    metadata.compile_sdk = root.attrib.get(android_attr("compileSdkVersion"), "")

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        metadata.min_sdk = uses_sdk.attrib.get(android_attr("minSdkVersion"), "")
        metadata.target_sdk = uses_sdk.attrib.get(android_attr("targetSdkVersion"), "")

    for perm in root.findall("uses-permission"):
        name = perm.attrib.get(android_attr("name"))
        if name:
            metadata.permissions.append(name)

    for perm in root.findall("permission"):
        name = perm.attrib.get(android_attr("name"))
        if name:
            metadata.custom_permissions.append(name)

    app = root.find("application")
    if app is None:
        return
    metadata.app_name = app.attrib.get(android_attr("label"), "")
    metadata.debuggable = _bool_attr(app.attrib.get(android_attr("debuggable")))
    metadata.allow_backup = _bool_attr(app.attrib.get(android_attr("allowBackup")))
    metadata.uses_cleartext_traffic = _bool_attr(
        app.attrib.get(android_attr("usesCleartextTraffic"))
    )
    metadata.network_security_config = app.attrib.get(android_attr("networkSecurityConfig"), "")

    component_map = {
        "activity": "activity",
        "activity-alias": "activity-alias",
        "service": "service",
        "receiver": "receiver",
        "provider": "provider",
    }
    for tag, component_type in component_map.items():
        for element in app.findall(tag):
            name = element.attrib.get(android_attr("name"), "")
            exported = _bool_attr(element.attrib.get(android_attr("exported")))
            permission = element.attrib.get(android_attr("permission"))
            intent_filters = len(element.findall("intent-filter"))
            if exported is None and intent_filters > 0:
                exported = True
            metadata.components.append(
                ComponentInfo(
                    component_type=component_type,
                    name=name,
                    exported=exported,
                    permission=permission,
                    intent_filters=intent_filters,
                    file_path=path,
                )
            )


def _populate_from_androguard(metadata: APKMetadata, apk_path: Path) -> None:
    try:
        from androguard.core.apk import APK  # type: ignore

        apk = APK(str(apk_path))
        metadata.package_name = metadata.package_name or apk.get_package()
        metadata.app_name = metadata.app_name or (apk.get_app_name() or "")
        metadata.version_name = metadata.version_name or (apk.get_androidversion_name() or "")
        metadata.version_code = metadata.version_code or (apk.get_androidversion_code() or "")
        metadata.permissions = sorted(set(metadata.permissions + list(apk.get_permissions())))
        target_sdk = apk.get_target_sdk_version()
        min_sdk = apk.get_min_sdk_version()
        metadata.target_sdk = metadata.target_sdk or (str(target_sdk) if target_sdk else "")
        metadata.min_sdk = metadata.min_sdk or (str(min_sdk) if min_sdk else "")
    except Exception:
        return


def _native_libraries(extracted_dir: Path) -> list[str]:
    libs: list[str] = []
    lib_dir = extracted_dir / "lib"
    if lib_dir.exists():
        for path in lib_dir.rglob("*.so"):
            libs.append(str(path.relative_to(extracted_dir)))
    return sorted(libs)
