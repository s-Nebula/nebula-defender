/*
 * Reglas de Nebula Defender para buscar implantes conocidos en memoria.
 * Escritas por Nebula Auditor (FORBIDDEN S.A.S.). GPL-3.0-or-later.
 *
 * Son reglas genéricas y conservadoras: buscan cadenas y estructuras que las
 * herramientas de ataque dejan en memoria. Una coincidencia no es una condena:
 * siempre hay que revisar el proceso.
 */

rule NebulaDefender_Prueba
{
    meta:
        descripcion = "Marcador del simulador de Nebula Defender (inofensivo)"
        gravedad = "info"
    strings:
        $m = "NEBULA-DEFENDER-PRUEBA-INOFENSIVA" ascii wide
    condition:
        $m
}

rule Meterpreter_Reflectivo
{
    meta:
        descripcion = "Cadenas de Meterpreter (Metasploit) cargado en memoria"
        gravedad = "crítica"
        mitre = "T1620"
    strings:
        $a = "ReflectiveLoader" ascii
        $b = "metsrv.dll" ascii nocase
        $c = "stdapi_sys_process_execute" ascii
        $d = "core_channel_open" ascii
        $e = "ext_server_stdapi" ascii
    condition:
        2 of them
}

rule CobaltStrike_Beacon_Cadenas
{
    meta:
        descripcion = "Cadenas típicas de un beacon de Cobalt Strike"
        gravedad = "crítica"
        mitre = "T1055"
    strings:
        $a = "beacon.dll" ascii nocase
        $b = "beacon.x64.dll" ascii nocase
        $c = "%s as %s\\%s: %d" ascii
        $d = "Started service %s on %s" ascii
        $e = "could not spawn %s: %d" ascii
        $f = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/')" ascii
    condition:
        2 of them
}

rule Mimikatz_EnMemoria
{
    meta:
        descripcion = "Mimikatz cargado en memoria (robo de credenciales)"
        gravedad = "crítica"
        mitre = "T1003.001"
    strings:
        $a = "sekurlsa::logonpasswords" ascii wide nocase
        $b = "gentilkiwi" ascii wide
        $c = "mimikatz" ascii wide nocase
        $d = "kerberos::golden" ascii wide nocase
        $e = "lsadump::sam" ascii wide nocase
    condition:
        2 of them
}

rule Sliver_Implante
{
    meta:
        descripcion = "Implante de Sliver C2 (Go)"
        gravedad = "crítica"
        mitre = "T1071"
    strings:
        $a = "sliverpb" ascii
        $b = "github.com/bishopfox/sliver" ascii
        $c = "/sliver/protobuf/" ascii
    condition:
        any of them
}

rule Shellcode_x64_BusquedaDeAPI
{
    meta:
        descripcion = "Arranque típico de shellcode x64 que recorre el PEB para encontrar funciones"
        gravedad = "alta"
        mitre = "T1055"
    strings:
        // mov rax, gs:[0x60]  (PEB)
        $peb1 = { 65 48 8B 04 25 60 00 00 00 }
        $peb2 = { 65 48 8B 14 25 60 00 00 00 }
        // hash ror13 de LoadLibraryA / kernel32 (Metasploit block_api)
        $ror13 = { 41 C1 C9 0D 41 01 C1 }
    condition:
        any of ($peb*) and $ror13
}
