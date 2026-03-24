"""
Moduli:
1. KeyloggerDetector (Orchestratore)
   - Inietta le dipendenze (DetectionResult) nei singoli moduli.
   - Gestisce l'esecuzione in Fault Tolerance (cattura eccezioni per evitare crash).
   - genera poi un report finale.

2. DetectionResult
   - Mantiene lo stato condiviso della scansione.
   - Calcola un Risk Score euristico (0-100) pesato sulla gravità delle minacce.

3. ProcessAnalyzer (Analisi Dinamica - Approccio Blacklist)
   - Intercetta processi malevoli noti e path esplicitamente sospetti (es. Temp).
   - Rileva Tecniche di Evasione: individua processi eseguiti con interfaccia grafica nascosta 
   (Stealth GUI) richiamando le API di Windows.

4. SuspiciousProcessAnalyzer (Analisi Dinamica -  Whitelist)
   - Analizza la Memoria RAM (memory_maps) dei processi eseguiti fuori dai percorsi 
     di sistema sicuri (Program Files, System32).
   - Rileva l'hooking della tastiera incrociando path anomali con il caricamento 
     delle librerie di input (user32.dll, dinput8.dll).

5. PynputDetector (Analisi Statica )
   - Compensa l'invisibilità del bytecode nella RAM effettuando analisi statica.
   - Scansiona il file system alla ricerca di script .py contenenti firme di keylogging come pynput. 
   
6. FileSystemAnalyzer (Analisi Comportamentale ed Euristica)
   - Cerca i file di output (log) generati dai keylogger.
   - Valuta i metadati (dimensione, età del file) ed esegue un controllo sui nomi.
   - Applica regex e controlli di struttura per distinguere un log applicativo legittimo da un dump di battiture di tasti.

7. RegistryAnalyzer (Analisi di Persistenza)
   - Ispeziona le chiavi di registro (HKCU/HKLM Run e RunOnce).
   - Rileva meccanismi di Autostart e persistenza del malware al riavvio dell'OS.

8. NetworkAnalyzer (Analisi di Rete)
   - Mappa i socket di rete attivi (ESTABLISHED).
   - Segnala processi che tentano l'esfiltrazione dei dati su porte non standard.
"""
import os
import sys
import time
import hashlib
import logging
import platform
import threading
import subprocess
from datetime import datetime
from pathlib import Path
""" prime 70 righe: import e setup logging"""
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

IS_WINDOWS = platform.system() == "Windows"

if IS_WINDOWS:
    try:
        import winreg
        import ctypes
        WINREG_AVAILABLE = True
    except ImportError:
        WINREG_AVAILABLE = False
else:
    WINREG_AVAILABLE = False

"""modulo per il logging delle attività del detector, sia su console che su file."""
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("keylogger_detector.log", encoding="utf-8"),
    ],
)
log = logging.getLogger("KeyloggerDetector")

"""api del sistema sospette"""
SUSPICIOUS_API = [
    "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState",
    "RegisterHotKey", "MapVirtualKey", "keybd_event", "SendInput",
]

"""moduli Python sospetti per keylogging"""
SUSPICIOUS_PYTHON_MODULES = [
    "pynput", "pynput.keyboard", "keyboard", "pyxhook", "win32api",
]

"""alcuni nomi di esempio di keylogger"""
KNOWN_MALICIOUS_PROCESS_NAMES = [
    "keylogger", "kl.exe", "ardamax", "revealer", "refog",
    "spyrix", "actual_keylogger", "iwantsoft",
]

"""path chiavi di registro comuni usate per la persistenza dei malware su win"""
PERSISTENCE_REG_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
]

"""estensioni di file sospette per i log dei keylogger"""
SUSPICIOUS_LOG_EXTENSIONS = [".kl", ".klg", ".log", ".dat", ".rec"]

"""percorsi sospetti dove un keylogger potrebbe nascondere i suoi log spesso nascosti all'utente"""
SUSPICIOUS_PATHS = [
    os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows"),
    os.path.join(os.environ.get("TEMP", ""), ""),
    os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Temp"),
]

"""risultato delle ricerche"""
class DetectionResult:
    def __init__(self):
        self.alerts = []
        self.warnings = []
        self.info = []
        self.score = 0

    def add_alert(self, msg, score=10):
        self.alerts.append(msg)
        self.score = min(100, self.score + score)
        log.warning(f"ALERT: {msg}")

    def add_warning(self, msg, score=5):
        self.warnings.append(msg)
        self.score = min(100, self.score + score)
        log.warning(f"WARN: {msg}")

    def add_info(self, msg):
        self.info.append(msg)
        log.info(f"INFO: {msg}")

    def risk_level(self):
        if self.score >= 50:
            return "ALTO"
        elif self.score >= 20:
            return "MEDIO"
        elif self.score > 0:
            return "BASSO"
        else:
            return "NESSUNO"

    def report(self):
        sep = "=" * 60
        print(f"\n{sep}")
        print(f"  REPORT RILEVAMENTO KEYLOGGER")
        print(f"  Data/Ora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  Livello di rischio: {self.risk_level()} (score: {self.score}/100)")
        print(sep)
        if self.alerts:
            print(f"\n ALERT CRITICI ({len(self.alerts)}):")
            for a in self.alerts:
                print(f"   • {a}")
        if self.warnings:
            print(f"\n WARNING ({len(self.warnings)}):")
            for w in self.warnings:
                print(f"   • {w}")
        if self.info:
            print(f"\nℹ  INFO ({len(self.info)}):")
            for i in self.info:
                print(f"   • {i}")
        print(f"\n{sep}\n")
        return self.score

"""modulo per analizzare i processi in esecuzione cercando segnali di keylogger"""
class ProcessAnalyzer:
    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        log.info("Analisi processi in corso...")
        if not PSUTIL_AVAILABLE:
            self.result.add_info("psutil non disponibile: analisi processi saltata.")
            return
        """cerco per ogni processo tranne questo in esecuzione"""
        current_pid = os.getpid()
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                if proc.pid == current_pid:
                    continue
                self._check_process(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue

    def _check_process(self, proc):
        name = (proc.info["name"] or "").lower()
        exe  = (proc.info["exe"]  or "").lower()

        """Controllo se il nome del processo contiene parole chiave sospette."""
        for mal in KNOWN_MALICIOUS_PROCESS_NAMES:
            if mal in name:
                self.result.add_alert(f"Processo sospetto trovato: {proc.info['name']} (PID {proc.pid})", score=30)

        """Controllo se è un processo Python se si faccio un controllo più approfondito"""
       # if "python" in name:
         #   self._check_python_process(proc)

        """controllo se il processo arriva da dir sospette"""
        suspicious_dirs = ["\\temp\\", "\\tmp\\", "appdata\\roaming\\microsoft\\windows"]
        in_suspicious_dir = False
        for sd in suspicious_dirs:
            if sd in exe:
                in_suspicious_dir = True
                self.result.add_warning(f"Processo in percorso sospetto: {exe} (PID {proc.pid})", score=5)
                break
        """per limitare i falsi positivi faccio questo controllo solo se è python o se usa una dir sospetta"""
        if IS_WINDOWS and (in_suspicious_dir or "python" in name):
            self._check_hidden_window(proc)

#    def _check_python_process(self, proc):
 #       """Controlla se un processo Python carica moduli o librerie sospette."""
  #      try:
   #         """Analisi della Riga di Comando chiedo al sistema operativo la stringa esatta usata per avviare il programma"""
    #        """non controlla se ad esempio librerie sospette"""
     #       cmdline = " ".join(proc.info.get("cmdline") or []).lower()
      #      for mod in SUSPICIOUS_PYTHON_MODULES:
       #         if mod in cmdline:
        #            self.result.add_alert(f"Processo Python con modulo sospetto '{mod}': PID {proc.pid}", score=25)
        #           return
        #except (psutil.AccessDenied, psutil.NoSuchProcess):
        #    pass
        #try:
         #   """chiedo al sistema operativo la lista di tutti i percorsi di questi file caricati in quel preciso istante. ovvero le librerie"""
         #   maps = [m.path.lower() for m in proc.memory_maps()]
         #   """confronto con queste librerie o moduli sospetti che sono usati per il keylogging"""
         #   pynput_indicators = ["pynput", "_xlib", "evdev", "uinput", "xlib" + os.sep]
         #   for indicator in pynput_indicators:
         #       for m in maps:
         #           if indicator in m:
         #               self.result.add_alert(f"Processo Python carica libreria di input '{indicator}': PID {proc.pid}", score=20)
         #               return
        #except (psutil.AccessDenied, psutil.NoSuchProcess, NotImplementedError, OSError):
         #   pass

    def _check_hidden_window(self, proc):
        """controlla se il processo usa finestre nascoste"""
        try:
            import ctypes
            """libreria che gestisce GUI"""
            user32 = ctypes.windll.user32
            visible_windows = []
            pid_buf = ctypes.c_ulong(0)
            """funzione di win che scorre tutte le finestre aperte in un momento e chiama la callback per ognuna"""
            EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))

            """callback"""
            def callback(hwnd, _):
                """per ogni finestra chiedo a windows a quale processo appartiene e se è visibile"""
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_buf))
                """se la finestra è del processo che sto analizzando ed è invisibile la salvo come finestra sospetta"""
                if pid_buf.value == proc.pid and user32.IsWindowVisible(hwnd):
                    visible_windows.append(hwnd)
                return True

            """scateno la funzione se il processo non ha finestre invisibili controllo che non sia nella whitelist"""
            user32.EnumWindows(EnumWindowsProc(callback), 0)
            if len(visible_windows) == 0:
                name = (proc.info["name"] or "").lower()
                generic_names = ["svchost", "conhost", "csrss", "smss", "wininit", "services", "lsass", "spoolsv", "taskhostw"]
                if name not in generic_names:
                    cmd = " ".join(proc.info.get("cmdline") or [])
                    self.result.add_warning(f"Processo stealth (no GUI): {proc.info['name']} (PID {proc.pid}) {cmd}", score=5)
                    #self.result.add_warning(f"Processo stealth (no GUI) in percorso anomalo: {proc.info['name']} (PID {proc.pid})", score=5)
        except Exception:
            pass

class RegistryAnalyzer:
    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        if not IS_WINDOWS or not WINREG_AVAILABLE:
            return
        log.info("Analisi registro di sistema in corso...")
        for key_path in PERSISTENCE_REG_KEYS:
            """controllo le chiavi di registro klm comuni a tutti gli utenti e klcu specifiche l'utente"""
            self._scan_key(winreg.HKEY_LOCAL_MACHINE, key_path, "HKLM")
            self._scan_key(winreg.HKEY_CURRENT_USER,  key_path, "HKCU")

    def _scan_key(self, hive, key_path, hive_name):
        try:
            """api per aprire la chiave di registro in hive"""
            """i keylogger aggiungono le voci ad alcune chiavi e noi controlliamo se ci sono voci sospette in queste chiavi"""
            key = winreg.OpenKey(hive, key_path)
        except FileNotFoundError:
            return
        """non so quante voci ci sono in questo registro"""
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
                self._evaluate_entry(hive_name, key_path, name, str(value))
                i += 1
            except OSError:
                break
        winreg.CloseKey(key)

    def _evaluate_entry(self, hive, path, name, value):
        value_lower = value.lower()
        if "temp" in value_lower or "tmp" in value_lower:
            self.result.add_alert(f"Voce di registro sospetta in {hive}\\{path}: '{name}' -> {value}", score=20)
        elif "keylog" in value_lower or "kl.exe" in value_lower:
            self.result.add_alert(f"Voce di registro con nome malevolo: '{name}' -> {value}", score=25)
        else:
            self.result.add_info(f"Voce di avvio automatico: [{hive}] '{name}' -> {value[:10]}")


class FileSystemAnalyzer:
    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        log.info("Analisi filesystem in corso...")
        self._seen = set()  #set perche evita di processare lo stesso file due volte
        for directory in self._get_scan_dirs():
            if os.path.isdir(directory):
                self._scan_directory(directory)

    def _get_scan_dirs(self):
        dirs = []
        if IS_WINDOWS:
            """os envirion chiede al sistema il path di queste cartelle"""     
            dirs += [os.environ.get("APPDATA", ""), os.environ.get("TEMP", ""),
                     os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Temp")]  # cerco di andare a prendere windir(quella principale di installazione) senno vado su c e poi ci metto \temp altra cartella critica
        percorsi_validi = [] 
        for cartella in dirs:
            if cartella != "":  # Se il percorso esiste e non è vuoto
                percorsi_validi.append(cartella)              
        return percorsi_validi

    def _scan_directory(self, directory):
        try:
            for root, _, files in os.walk(directory):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    real  = os.path.realpath(fpath)
                    if real in self._seen:  #se è gia presente non lo controllo di nuovo
                        continue
                    self._seen.add(real)
                    self._evaluate_file(fpath)
        except PermissionError:
            pass

    def _evaluate_file(self, fpath):
        """Valuta un file cercando comportamenti sospetti
        Approccio comportamentale:
        uso combinazione di fattori: posizione + età + contenuto.
        - Un nome esplicitamente sospetto (keylog, keystroke) è un segnale extra, ma non l'unico criterio.
        """
        ext  = Path(fpath).suffix.lower()
        name = Path(fpath).name.lower()

        if ext not in SUSPICIOUS_LOG_EXTENSIONS: # se l'estensione non è sospetta, skip
            return

        # Valutazione comportamentale
        try:
            stat = os.stat(fpath) #mi ritorna le statistiche metadati
            age_hours = (time.time() - stat.st_mtime) / 3600 #calcolo le ore di vita del file
            if age_hours >= 24 or stat.st_size == 0: #se vuoto o vecchio skippo
                return

            keylog_score, reasons = self._keylog_score(fpath)

            # Score >= 2 significa almeno 2 indicatori indipendenti: bassa probabilità di falso positivo
            if keylog_score >= 2:
                self.result.add_alert(
                    f"File con comportamento da keylog: {fpath} "
                    f"({stat.st_size}B, {age_hours:.1f}h fa) — indicatori: {', '.join(reasons)}",
                    score=20,
                )
            # Nome esplicitamente sospetto: segnale extra, score indipendente
            if any(s in name for s in ["keylog", "keystroke", "klog"]):
                self.result.add_alert(
                    f"File con nome sospetto: {fpath}",
                    score=15,
                )
        except OSError:
            pass

    def _keylog_score(self, fpath):
        """Ritorna (score, lista_motivi). Score >= 2 = comportamento da keylog.
        Un log software legittimo ha struttura: timestamp + livello + messaggio.
        Un keylog pynput ha: caratteri digitati + tag tipo [Key.space], [Key.enter].

        controllo: Tag pynput [key.backspace] ecc.. 
        Non ha una struttura assenza di timestamp livelli log (INFO/ERROR/WARN),
        molte righe di 1-3 caratteri
        """
        #regex
        import re
        score = 0
        reasons = []

        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(4096) #leggo solo 4k perchè a volte troppo grande e crasha 
        except OSError:
            return 0, []

        if not content.strip():
            return 0, []

        # Indicatore 1: tag pynput nel contenuto
        pynput_tags = ["[key.space]", "[key.enter]", "[key.backspace]",
                       "[key.shift]", "[key.ctrl]", "[key.tab]", "[key."]
        if any(tag in content.lower() for tag in pynput_tags): #per ogni tag in pynputTags controllo se è presente nel file
            score += 1
            reasons.append("tag pynput")

        # Indicatore 2: assenza di struttura da log software
        log_keywords = ["info ", "error ", "warn ", "debug ", "critical ",
                        "traceback", "exception", "http/", "get /", "post /"]
        has_log_structure = any(kw in content.lower() for kw in log_keywords)
        has_timestamp = bool(re.search(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}', content)) #cerco i timestamp di tipo yyyy-mm-dd hh:mm o yyyy-mm-ddThh:mm
        if not has_log_structure and not has_timestamp:
            score += 1
            reasons.append("no struttura log")

        # Indicatore 3: alta densità di righe molto corte (tasti singoli)
        lines = [l for l in content.splitlines() if l.strip()]
        if lines:
            short_lines = sum(1 for l in lines if len(l.strip()) <= 3)
            if short_lines / len(lines) > 0.4:
                score += 1
                reasons.append(f"righe corte ({short_lines}/{len(lines)})")

        return score, reasons


class NetworkAnalyzer:
    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        if not PSUTIL_AVAILABLE:
            return
        log.info("Analisi connessioni di rete in corso...")
        try:
            connections = psutil.net_connections(kind="inet") #sia ipv4 che ipv6
        except psutil.AccessDenied:
            self.result.add_info("Accesso connessioni negato (esegui come amministratore).")
            return

        for conn in connections:
            if conn.status == "ESTABLISHED" and conn.raddr: #connessione attiva con indirizzo remoto
                rport = conn.raddr.port
                safe_ports = {80, 443, 53, 22, 21, 25, 110, 143, 993, 995,
                              3306, 5432, 4070, 39910, 5228}
                if rport not in safe_ports and conn.pid: #approccio vecchio con hacker che utilizza porte strane, bisognerebbe controllare le porte normali incrociando con il processo
                    try:
                        proc = psutil.Process(conn.pid)
                        if conn.raddr.ip != "127.0.0.1":
                            self.result.add_warning(
                                f"Connessione sospetta: {proc.name()} (PID {conn.pid}) -> {conn.raddr.ip}:{rport}",
                                score=10,
                            )
                    except psutil.NoSuchProcess:
                        pass


class PynputDetector:
    KEYLOGGER_SIGNATURES = [
        ("pynput",           "on_press"),
        ("pynput.keyboard",  "Listener"),
        ("import keyboard",  "on_press"),
        ("GetAsyncKeyState", "VK_"),
        ("SetWindowsHookEx", "WH_KEYBOARD"),
    ]

    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        log.info("Analisi statica script Python in corso...")
        self._seen_files = set()
        for directory in self._get_scan_dirs():
            if os.path.isdir(directory):
                self._scan_dir(directory)#scan

    def _get_scan_dirs(self): #solito ritorna tutte le cartelle 
        dirs = [
            os.path.expanduser("~"), os.getcwd(),
            os.path.dirname(os.path.abspath(__file__)),
            os.environ.get("TEMP", ""), os.environ.get("APPDATA", ""),
        ]
        seen, result = set(), []
        for d in dirs:
            if d and os.path.isdir(d) and d not in seen:
                seen.add(d)
                result.append(d)
        return result

    def _scan_dir(self, directory):
        try:
            for root, _, files in os.walk(directory): #mi restituisce tupla root, sottocartelle, file
                skip = ["site-packages", ".git", "node_modules", "__pycache__",
                        "windows\\system32", "windows\\syswow64", "history"]
                if any(s in root.lower() for s in skip):#se è in una cartella sicura skip
                    continue
                for fname in files:
                    if fname.endswith(".py"): #controllo solo i file python
                        fpath = os.path.join(root, fname)
                        real = os.path.realpath(fpath) # Trova il percorso reale assoluto
                        if real in self._seen_files:
                            continue # Se l'ho già visto (es. ci sono arrivato da un'altra cartella), lo salto
                        self._seen_files.add(real)     # Lo aggiungo alla lista dei "già visti"
                        self._analyze_script(os.path.join(root, fname))
        except PermissionError:
            pass

    def _analyze_script(self, fpath):
        if os.path.abspath(fpath) == os.path.abspath(__file__): #controlla che non sia questo il file da analizzare
            return
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f: #apro e provo ad ignorare i errori di encoding
                source = f.read()
        except OSError:
            return

        source_lower = source.lower()
        for import_pattern, usage_pattern in self.KEYLOGGER_SIGNATURES:
            if import_pattern.lower() in source_lower and usage_pattern.lower() in source_lower:
                sha256 = hashlib.sha256(source.encode()).hexdigest()[:12] #una volta trovato il sospetto calcolo hash per identificarlo
                self.result.add_alert(
                    f"Script Python con firma keylogger ({import_pattern} + {usage_pattern}): "
                    f"{fpath}  [sha256: {sha256}]",
                    score=40,
                )
                return


class SuspiciousProcessAnalyzer:
    """Cerca processi che caricano API di input da percorsi anomali.
        Verificare se un processo in una posizione anomala (TEMP, AppData)
        carica user32.dll o dinput8.dll — le DLL che contengono le API di hook.
      - L'incrocio posizione anomala + DLL di input è il segnale rilevante.
    """

    # DLL che espongono API di hooking tastiera
    INPUT_HOOK_DLLS = [
        "user32.dll",    # SetWindowsHookEx, GetAsyncKeyState, RegisterHotKey
        "dinput8.dll",   # DirectInput (hook tastiera)
        "dinput.dll",    # DirectInput versione vecchis
    ]

    # Percorsi legittimi per i processi di sistema — tutto il resto è sospetto
    LEGITIMATE_PATHS = [
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\program files\\",
        "\\program files (x86)\\",
    ]

    def __init__(self, result: DetectionResult):
        self.result = result

    def run(self):
        if not IS_WINDOWS:
            self.result.add_info("SuspiciousProcessAnalyzer: disponibile solo su Windows.")
            return

        log.info("Analisi processi con DLL di input in percorsi anomali...")
        self._check_via_wmic()

    def _check_via_wmic(self):
        """Usa tasklist per trovare processi che caricano DLL di input.
            ottengo tutti i processi che usano user32.dll o dinput8.dll e controllo se il loro eseguibile è in un percorso anomalo.
        """
        if not PSUTIL_AVAILABLE:
            self.result.add_info("psutil non disponibile: analisi DLL saltata.")
            return

        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                exe = (proc.info["exe"] or "").lower()
                if not exe:
                    continue

                # Processo in percorso legittimo? Skip.
                if any(legit in exe for legit in self.LEGITIMATE_PATHS):
                    continue

                # Processo in percorso anomalo: controlla le DLL caricate
                in_suspicious_path = any(p in exe for p in ["\\temp\\", "\\tmp\\", "appdata\\roaming\\"])
                if not in_suspicious_path:
                    continue

                # Controlla se carica DLL di input
                try:
                    loaded = [m.path.lower() for m in proc.memory_maps()]
                except (psutil.AccessDenied, NotImplementedError, OSError):
                    continue

                #controllo se quelle ddl sono quelle pericolose
                for dll in self.INPUT_HOOK_DLLS:
                    if any(dll in m for m in loaded):
                        self.result.add_alert(
                            f"Processo in percorso anomalo carica '{dll}' (potenziale hook input): "
                            f"{proc.info['name']} (PID {proc.pid}) -> {exe}",
                            score=20,
                        ) 
                        break  # Un alert per processo è sufficiente

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            except Exception:
                continue


class KeyloggerDetector:
    def __init__(self, full_scan=True):
        self.result = DetectionResult()
        self.full_scan = full_scan
        self.modules = [
            ProcessAnalyzer(self.result),
            RegistryAnalyzer(self.result),
            FileSystemAnalyzer(self.result),
            NetworkAnalyzer(self.result),
            PynputDetector(self.result),
            SuspiciousProcessAnalyzer(self.result),
        ]

    def scan(self):
        print("\n" + "=" * 60)
        print("  KEYLOGGER DETECTOR - Avvio scansione")
        print(f"  Sistema: {platform.system()} {platform.release()}")
        print(f"  Utente:  {os.environ.get('USERNAME', os.environ.get('USER', 'sconosciuto'))}")
        print("=" * 60 + "\n")
        start = time.time()
        for module in self.modules:
            try:
                module.run()
            except Exception as e:
                self.result.add_info(f"Errore nel modulo {module.__class__.__name__}: {e}")
        self.result.add_info(f"Scansione completata in {time.time() - start:.2f} secondi.")
        score = self.result.report()
        self._save_report()
        return score

    def _save_report(self):
        report_path = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(f"KEYLOGGER DETECTOR REPORT\nData: {datetime.now()}\n"
                    f"Score rischio: {self.result.score}/100\nLivello: {self.result.risk_level()}\n\nALERT:\n")
            for a in self.result.alerts:
                f.write(f"  [!] {a}\n")
            f.write("\nWARNING:\n")
            for w in self.result.warnings:
                f.write(f"  [W] {w}\n")
            f.write("\nINFO:\n")
            for i in self.result.info:
                f.write(f"  [i] {i}\n")
        log.info(f"Report salvato in: {report_path}")

def main():
    # Poiché è uno scanner On-Demand, non servono argomenti complessi da terminale.
    # Istanziamo direttamente il Detector e avviamo la scansione.
    detector = KeyloggerDetector()
    final_score = detector.scan()
    
    # Exit code standard (POSIX): 
    # 0 = Esecuzione pulita (Nessun rischio grave)
    # 1 = Errore o minaccia rilevata (Score >= 50)
    sys.exit(1 if final_score >= 50 else 0)

if __name__ == "__main__":
    main()