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
        description = "Wails v2 Go app with a bound main.(*App) method whose name mixes Latin and Cyrillic (homoglyph-hidden backdoor method, e.g. 'Dо' U+043E, 'GеtStаts')"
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
        $mask = "main.maskToRegex\x00" ascii
        $t01 = "main.checkup\x00" ascii
        $t02 = "main.GetCont\x00" ascii
        $t03 = "main.GetConfig\x00" ascii
        $t04 = "main.AddrFromKey\x00" ascii
        $t05 = "main.deriveKey\x00" ascii
        $t06 = "main.Decrypt\x00" ascii
        $t07 = "main.sendNotify\x00" ascii
        $t08 = "main.IsE\x00" ascii
        $t09 = "main.FindProcessByName\x00" ascii
        $t10 = "main.RunMeElevated\x00" ascii
        $t11 = "main.Rundll32\x00" ascii
        $t12 = "main.platformLaunch\x00" ascii
        $t13 = "main.getAppDataFolder\x00" ascii
        $t14 = "main.CheckCompatibilities\x00" ascii
        $t15 = "main.RunDLLMiMain\x00" ascii
        $t16 = "main.failureIF\x00" ascii
        $t17 = "main.sendCompatibility\x00" ascii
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
