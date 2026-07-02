rule Android_Private_Key_Marker
{
    meta:
        description = "Detects private key markers in APK artifacts"
        severity = "critical"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $ec = "-----BEGIN EC PRIVATE KEY-----"
        $generic = "-----BEGIN PRIVATE KEY-----"
    condition:
        any of them
}

rule Android_Hardcoded_AWS_Key
{
    meta:
        description = "Detects AWS access key style tokens"
        severity = "critical"
    strings:
        $prefix1 = "AKIA"
        $prefix2 = "ASIA"
    condition:
        any of them
}

