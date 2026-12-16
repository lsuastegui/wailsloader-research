/*
   WailsLoader (Go/Wails v2 trojanized Microsoft Store apps) - hunting rules
   Author : Luis Suastegui (lsuastegui.github.io)
   Date   : 2026-12-09
   Basis  : static + dynamic analysis of 65bb68bc (2FA Code Engine), compared with
            9714e527 (PDF-Editor) and 603264cb (AdPayWorks).

   Tiers (broad -> narrow):
     1. WailsLoader_Hunt_Homoglyph_AppMethod  Wails app whose bound App method name contains Cyrillic
     2. WailsLoader_Hunt_Toolkit              shared main.* toolkit function names (pclntab)
     3. WailsLoader_Hunt_ConfigProtocol       config / C2 protocol strings (all-in-one branch)
     4. WailsLoader_2FACodeEngine_Build       this build only

   Notes
   - Go function names live NUL-terminated in the pclntab funcnametab and survive -trimpath and -s -w.
   - Tier 1 is intentionally broad for retrohunting: review every hit, do not alert on it.
*/

import "pe"

private rule WailsLoader_Go_Wails_PE
{
    meta:
        description = "Go PE that embeds the Wails v2 framework"
    strings:
        $go    = "Go buildinf:" ascii
        $wails = "github.com/wailsapp/wails/v2" ascii
    condition:
        uint16(0) == 0x5A4D and pe.is_pe and $go and $wails
}

rule WailsLoader_Hunt_Homoglyph_AppMethod
{
    meta:
        description = "Wails v2 Go app with a bound main.(*App) method whose name mixes Latin and Cyrillic (homoglyph-hidden backdoor method, e.g. Do with Cyrillic o U+043E, GetStats with Cyrillic e U+0435 and a U+0430)"
        author      = "Luis Suastegui"
        date        = "2026-12-09"
        confidence  = "medium - hunting"
        reference   = "lsuastegui.github.io"
        hash1       = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25"
        hash2       = "9714e527b424152df7391a7c9dc5b3a537c77ccfcb299d85d31f48771897c52b"
        hash3       = "603264cbf503d230902ee89324431bf3b81aebbdb31ca3cafe2deef0652405fc"
    strings:
        // main.(*App).<Latin>{1,16}<Cyrillic U+0400-U+045F><Latin/Cyrillic>{0,16}\0
        $hg = /main\.\(\*App\)\.[A-Za-z0-9_]{1,16}(\xD0[\x80-\xBF]|\xD1[\x80-\x9F])([A-Za-z0-9_]|\xD0[\x80-\xBF]|\xD1[\x80-\x9F]){0,16}\x00/
    condition:
        WailsLoader_Go_Wails_PE and $hg
}

rule WailsLoader_Hunt_Toolkit
{
    meta:
        description = "Wails v2 Go app carrying the WailsLoader main.* toolkit (dead-drop mask, AV check, keyed config, launch helpers)"
        author      = "Luis Suastegui"
        date        = "2026-12-09"
        confidence  = "high"
        hash1       = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25"
        hash2       = "603264cbf503d230902ee89324431bf3b81aebbdb31ca3cafe2deef0652405fc"
    strings:
        $mask = { 6D 61 69 6E 2E 6D 61 73 6B 54 6F 52 65 67 65 78 00 }  // "main.maskToRegex" + NUL
        $t01 = { 6D 61 69 6E 2E 63 68 65 63 6B 75 70 00 }  // "main.checkup" + NUL
        $t02 = { 6D 61 69 6E 2E 47 65 74 43 6F 6E 74 00 }  // "main.GetCont" + NUL
        $t03 = { 6D 61 69 6E 2E 47 65 74 43 6F 6E 66 69 67 00 }  // "main.GetConfig" + NUL
        $t04 = { 6D 61 69 6E 2E 41 64 64 72 46 72 6F 6D 4B 65 79 00 }  // "main.AddrFromKey" + NUL
        $t05 = { 6D 61 69 6E 2E 64 65 72 69 76 65 4B 65 79 00 }  // "main.deriveKey" + NUL
        $t06 = { 6D 61 69 6E 2E 44 65 63 72 79 70 74 00 }  // "main.Decrypt" + NUL
        $t07 = { 6D 61 69 6E 2E 73 65 6E 64 4E 6F 74 69 66 79 00 }  // "main.sendNotify" + NUL
        $t08 = { 6D 61 69 6E 2E 49 73 45 00 }  // "main.IsE" + NUL
        $t09 = { 6D 61 69 6E 2E 46 69 6E 64 50 72 6F 63 65 73 73 42 79 4E 61 6D 65 00 }  // "main.FindProcessByName" + NUL
        $t10 = { 6D 61 69 6E 2E 52 75 6E 4D 65 45 6C 65 76 61 74 65 64 00 }  // "main.RunMeElevated" + NUL
        $t11 = { 6D 61 69 6E 2E 52 75 6E 64 6C 6C 33 32 00 }  // "main.Rundll32" + NUL
        $t12 = { 6D 61 69 6E 2E 70 6C 61 74 66 6F 72 6D 4C 61 75 6E 63 68 00 }  // "main.platformLaunch" + NUL
        $t13 = { 6D 61 69 6E 2E 67 65 74 41 70 70 44 61 74 61 46 6F 6C 64 65 72 00 }  // "main.getAppDataFolder" + NUL
        $t14 = { 6D 61 69 6E 2E 43 68 65 63 6B 43 6F 6D 70 61 74 69 62 69 6C 69 74 69 65 73 00 }  // "main.CheckCompatibilities" + NUL
        $t15 = { 6D 61 69 6E 2E 52 75 6E 44 4C 4C 4D 69 4D 61 69 6E 00 }  // "main.RunDLLMiMain" + NUL
        $t16 = { 6D 61 69 6E 2E 66 61 69 6C 75 72 65 49 46 00 }  // "main.failureIF" + NUL
        $t17 = { 6D 61 69 6E 2E 73 65 6E 64 43 6F 6D 70 61 74 69 62 69 6C 69 74 79 00 }  // "main.sendCompatibility" + NUL
    condition:
        WailsLoader_Go_Wails_PE and $mask and 4 of ($t*)
}

rule WailsLoader_Hunt_ConfigProtocol
{
    meta:
        description = "WailsLoader config/C2 protocol strings: payload modes, remote config fields, telemetry header, {\"enc\":...} wrapper, Telegram dead drop"
        author      = "Luis Suastegui"
        date        = "2026-12-09"
        confidence  = "high"
        hash1       = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25"
    strings:
        $p1 = "dll_rundll32" ascii
        $p2 = "dll_mi_main" ascii
        $c1 = "trigger_process" ascii
        $c2 = "dll_cap_func" ascii
        $c3 = "enable_uac" ascii
        $c4 = "enable_ex" ascii
        $c5 = "check_av" ascii
        $h1 = "expectd" ascii
        $e1 = "json:\"enc\"" ascii
        $tg = "https://t.me/+" ascii
    condition:
        WailsLoader_Go_Wails_PE and $tg and 4 of ($p*, $c*, $h1, $e1)
}

rule WailsLoader_2FACodeEngine_Build
{
    meta:
        description = "WailsLoader build distributed as '2FA Code Engine' (Microsoft Store, wave 1): static key, path address, dead drop, marker"
        author      = "Luis Suastegui"
        date        = "2026-12-09"
        confidence  = "high"
        hash1       = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25"
    strings:
        $key  = "866869b20feeb5f73692cf38de51759c6d3051b92c7048dc7fc5ebdcd9a53b83" ascii
        $addr = "0xa560979152cd0584a1902271b0B0FD11C017a8B0" ascii
        $tg   = "t.me/+n_A3yiwNZa5kZmRi" ascii
        $mark = "fa2af*fa2af" ascii
        $name = "2fa_code_engine-authenticator" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule WailsLoader_2FACodeEngine_SigningCert
{
    meta:
        description = "PE signed with the FILIP KOZJAK code-signing cert seen on the 2FA Code Engine loader and installer"
        author = "Luis Suastegui"
        confidence = "high for this cert; the actor likely rotates certs per wave"
        cert_issuer = "SSL.com Code Signing Intermediate CA RSA R1"
        cert_valid = "2026-09-07 to 2027-09-07 (revoked)"
        hashes = "65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25, e27d133c3b29c1a0c0eca19b56dbb1db2f731db5c7b6dd3e7acacfdf49615cd3"
    condition:
        uint16(0) == 0x5A4D and
        for any i in (0 .. pe.number_of_signatures - 1) : (
            pe.signatures[i].thumbprint == "213e6698e8b0964934908dda361e085ce4d0e102" or
            pe.signatures[i].serial == "2f:59:30:37:d0:0b:56:79:00:80:51:87:1a:36:5c:a4"
        )
}

rule WailsLoader_Hunt_StaticPathCluster
{
    meta:
        description = "WailsLoader build carrying a known static C2 path address (first path segment, used by main.GetCont)"
        author = "Luis Suastegui"
        date = "2026-12-10"
        cluster_a560 = "2FA Code Engine 65bb68bc, PLCleaner 52710eb4"
        cluster_9a65 = "AdPayWorks 603264cb, Signature Nib 660f1a38"
    strings:
        $a560 = "0xa560979152cd0584a1902271b0B0FD11C017a8B0" ascii
        $9a65 = "0x9a6570C6d4a34C30ab1E0E1E206834aEBEe15275" ascii
        $4e8a = "0x4E8A988873843f2443eeE6C1523a58A223f1f77C" ascii
        $da37 = "0xda37dD401c5A5192250811915D4129505989A5f8" ascii
        $83ca = "0x83caB64A8Bb6aEE36DdE6e9f8e6eD666eb396efd" ascii
        $f449 = "0xF449f4f587B5149431F169Cc808E318C6a25d987" ascii
        $0753 = "0x07537e2e3d6DD58E8Bd7942b5b184368729486A9" ascii
    condition:
        WailsLoader_Go_Wails_PE and any of them
}
