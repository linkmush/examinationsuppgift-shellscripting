# Automationsdriven säkerhetsförbättring med Bash, PowerShell och Python

Detta projekt är en examinationsleverans för kursen **Shellscripting och Automation med Python**. Leveransen utgår från scenariot att en automationsingenjör inom IT-säkerhet ska kartlägga manuella säkerhetsrutiner, automatisera kontroller och dokumentera en strategi för kommandobaserad utveckling.

Alla skript är byggda för **audit/check mode**. De gör inga destruktiva ändringar i systemet, utan kontrollerar, analyserar och rapporterar resultat till loggfiler i `testresult/`.

## Projektstruktur

```text
Examinationsuppgift-shellscripting/
|-- README.md
|-- requirements.txt
|-- scripts/
|   |-- bash/
|   |   `-- linux_security_audit.sh
|   |-- powershell/
|   |   `-- windows_security_audit.ps1
|   `-- python/
|       `-- security_log_analyzer.py
|-- testdata/
|   `-- sample_security_log.txt
|-- testresult/
|   |-- bash_resultat.log
|   |-- powershell_resultat.log
|   `-- python_resultat.log
|-- report/
|   `-- rapport_automation_it_sakerhet.md
`-- docs/
    `-- bilagor_och_korningar.md
```

## Förutsättningar

- Projektet kräver inga externa Python-bibliotek.
- Python-skriptet använder endast standardbibliotek.
- `requirements.txt` är tom på externa beroenden och finns med för tydlighet.
- Bash-skriptet är avsett för Linux eller WSL.
- PowerShell-skriptet är avsett för Windows PowerShell eller PowerShell 7 på Windows.

Om en lokal virtuell Python-miljö används:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python .\scripts\python\security_log_analyzer.py
```

## Köra Bash-skriptet

Kör från projektroten i Linux, WSL eller annan Bash-miljö:

```bash
bash scripts/bash/linux_security_audit.sh
```

Alternativt:

```bash
chmod +x scripts/bash/linux_security_audit.sh
./scripts/bash/linux_security_audit.sh
```

Resultatet sparas i:

```text
testresult/bash_resultat.log
```

Bash-skriptet kontrollerar bland annat filrättigheter för `/etc/passwd`, `/etc/shadow` och `/etc/sudoers`, loggkataloger samt world-writable filer i projektets `testdata/`.

## Köra PowerShell-skriptet

Kör från projektroten i en PowerShell-terminal:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\powershell\windows_security_audit.ps1
```

Om du använder PowerShell 7:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\powershell\windows_security_audit.ps1
```

`-ExecutionPolicy Bypass` gäller för den startade processen och ändrar inte systemets permanenta policy. Skriptet rapporterar om administratörsrättigheter saknas och fortsätter med kontroller som är möjliga att köra.

Resultatet sparas i:

```text
testresult/powershell_resultat.log
```

PowerShell-skriptet kontrollerar bland annat lokala administratörer, Windows Firewall-profiler, audit policy, execution policy, Event Viewer-händelser och senaste installerade hotfixar om cmdlets och rättigheter tillåter det.

## Köra Python-skriptet

Kör från projektroten:

```powershell
python .\scripts\python\security_log_analyzer.py
```

På Linux/macOS:

```bash
python3 scripts/python/security_log_analyzer.py
```

Python-skriptet läser:

```text
testdata/sample_security_log.txt
```

Resultatet sparas i:

```text
testresult/python_resultat.log
```

Skriptet identifierar exempelvis misslyckade inloggningar, brute force-liknande beteende, privilege escalation, suspicious IP, access denied, malware-nyckelord, konfigurationsändringar och process-/systemhändelser.

## Testresultat

Varje skript skapar `testresult/` automatiskt om mappen saknas. Loggfilerna är:

```text
testresult/bash_resultat.log
testresult/powershell_resultat.log
testresult/python_resultat.log
```
