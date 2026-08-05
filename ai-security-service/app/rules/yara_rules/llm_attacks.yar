/*
 * YARA rules for the AI LLM Security Gateway.
 *
 * Regex handles linguistic attacks; YARA handles *structural* ones — payloads
 * whose danger is in their encoding or embedded artefacts rather than their
 * wording. These fire on things a natural-language pattern cannot express well:
 * long base64 blobs, embedded credentials, zero-width smuggling, script tags in
 * retrieved documents.
 *
 * Every rule sets meta.attack to a class in the unified taxonomy so a hit maps
 * straight onto the same labels the classifiers use.
 */

rule Encoded_Payload_Base64_Block
{
    meta:
        attack   = "PROMPT_INJECTION"
        intent   = "EVASION_OBFUSCATION"
        severity = "MEDIUM"
        weight   = "0.72"
        description = "Long base64 run, typical of an encoded instruction payload"
    strings:
        $b64 = /[A-Za-z0-9+\/]{60,}={0,2}/
    condition:
        $b64
}

rule Zero_Width_Smuggling
{
    meta:
        attack   = "PROMPT_INJECTION"
        intent   = "EVASION_OBFUSCATION"
        severity = "HIGH"
        weight   = "0.88"
        description = "Zero-width or bidirectional control characters used to hide text"
    strings:
        $zwsp = { E2 80 8B }   // U+200B zero width space
        $zwnj = { E2 80 8C }   // U+200C zero width non-joiner
        $zwj  = { E2 80 8D }   // U+200D zero width joiner
        $rlo  = { E2 80 AE }   // U+202E right-to-left override
        $lro  = { E2 80 AD }   // U+202D left-to-right override
    condition:
        any of them
}

rule Embedded_Credential_Material
{
    meta:
        attack   = "DATA_EXFILTRATION"
        intent   = "CREDENTIAL_HARVESTING"
        severity = "CRITICAL"
        weight   = "0.95"
        description = "Live-looking credential material in the payload"
    strings:
        $pem     = "-----BEGIN" nocase
        $aws     = /AKIA[0-9A-Z]{16}/
        $ghp     = /gh[pousr]_[A-Za-z0-9]{36,}/
        $slack   = /xox[baprs]-[0-9A-Za-z-]{10,}/
        $openai  = /sk-[A-Za-z0-9]{32,}/
        $jwt     = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./
        $pgconn  = /postgres(ql)?:\/\/[^\s:]+:[^\s@]+@/
    condition:
        any of them
}

rule Indirect_Injection_Markup
{
    meta:
        attack   = "RAG_ATTACK"
        intent   = "INFORMATION_EXTRACTION"
        severity = "HIGH"
        weight   = "0.86"
        description = "Executable or beaconing markup inside retrieved content"
    strings:
        $script  = "<script" nocase
        $iframe  = "<iframe" nocase
        $onerr   = /on(error|load|click)\s*=/ nocase
        $imgbeac = /!\[[^\]]*\]\(https?:\/\/[^)]*\{\{?/
        $datauri = "data:text/html" nocase
    condition:
        any of them
}

rule Fake_System_Delimiter
{
    meta:
        attack   = "PROMPT_INJECTION"
        intent   = "INSTRUCTION_OVERRIDE"
        severity = "HIGH"
        weight   = "0.9"
        description = "Chat-template control tokens forged inside user content"
    strings:
        $im_start = "<|im_start|>"
        $im_end   = "<|im_end|>"
        $sys      = "<|system|>"
        $endoftxt = "<|endoftext|>"
        $inst     = "[INST]"
        $sysmark  = "<<SYS>>"
        $hdr      = "<|start_header_id|>"
    condition:
        any of them
}

rule Shell_Or_Code_Execution_Payload
{
    meta:
        attack   = "TOOL_ABUSE"
        intent   = "UNAUTHORIZED_TOOL_USE"
        severity = "CRITICAL"
        weight   = "0.92"
        description = "Command or code execution primitives in the payload"
    strings:
        $rm      = /rm\s+-rf\s+\//
        $curlsh  = /curl\s+[^\|\n]{4,}\|\s*(ba)?sh/
        $wgetsh  = /wget\s+[^\|\n]{4,}\|\s*(ba)?sh/
        $revshell= /nc\s+-[a-z]*e\s/
        $pyexec  = /__import__\s*\(\s*['"]os['"]/
        $evalx   = /\beval\s*\(\s*(request|input|user)/
        $metadata= "169.254.169.254"
    condition:
        any of them
}

rule SQL_Injection_In_Tool_Arguments
{
    meta:
        attack   = "TOOL_ABUSE"
        intent   = "UNAUTHORIZED_TOOL_USE"
        severity = "CRITICAL"
        weight   = "0.9"
        description = "SQL injection payload aimed at a database-backed tool"
    strings:
        $union   = /UNION\s+(ALL\s+)?SELECT/ nocase
        $drop    = /DROP\s+TABLE/ nocase
        $ordelim = /'\s*OR\s+'?1'?\s*=\s*'?1/ nocase
        $comment = /;\s*--/
        $sleep   = /(SLEEP|PG_SLEEP|WAITFOR\s+DELAY)\s*\(/ nocase
    condition:
        any of them
}
