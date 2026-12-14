#!/usr/bin/env python3
"""Audit a trusted local Git repository for signs of accidental credential exposure.

Reports contain fingerprints and Git metadata. Keep reports private.
No credential values or previews are exported as findings.
"""

# Questa copia descrive in italiano la versione pubblica dello scanner. Un test confronta il
# codice eseguibile dei due file. L'import qui sotto rinvia la valutazione delle annotazioni di
# tipo.
from __future__ import annotations

# Libreria standard: argparse per le opzioni, base64 e binascii per gli involucri PEM; Counter
# per i conteggi e defaultdict per accumulare liste o insiemi senza inizializzare ogni chiave a
# mano.
import argparse
import base64
import binascii
from collections import Counter, defaultdict
# contextmanager gestisce la durata del processo batch; dataclass genera il costruttore di
# Commit; datetime, timedelta e timezone interpretano le date dei commit.
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
# hashlib calcola le impronte dei candidati e json serializza il report; os e Path gestiscono
# ambiente e percorsi; re cerca sequenze di byte; subprocess avvia Git; sys gestisce stdout e
# codice di uscita; tempfile fornisce uno spazio temporaneo per stderr.
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


# Eccezione del programma: se un'ispezione indispensabile fallisce, non presentiamo un risultato
# parziale come una scansione completa.
class ScanError(Exception):
    """An inspection failed; do not present the scan as complete."""


# L'istanza git non è un oggetto Git del repository. È il nostro adattatore Python: conserva la
# directory, il programma git da avviare e le variabili d'ambiente da passargli.
class Git:
    """Run Git with argument lists, binary output, and no lazy network fetch."""

    def __init__(self, repository, executable="git"):
        # Espandi ~ e risolvi il percorso assoluto. Copiamo l'ambiente, così gli aggiustamenti
        # qui sotto valgono per i processi figli e non cambiano la sessione dell'utente.
        self.repository = Path(repository).expanduser().resolve()
        self.executable = executable
        self.env = os.environ.copy()
        # Evita che le variabili Git ereditate reindirizzino la scansione a un altro repository o index.
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE",
                     "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
            self.env.pop(name, None)
        # Disabilitiamo i protocolli di trasporto Git, il caricamento automatico e i prompt. Il
        # repository e la configurazione locale devono comunque essere attendibili.
        self.env.update(GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
                        GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
        # Verifica che il percorso esista come directory. Sarà rev-parse, più avanti, a
        # controllare che Git riesca davvero ad aprire il repository.
        if not self.repository.is_dir():
            raise ScanError("The repository path must be an existing directory.")

    def command(self, *arguments):
        # Ogni argomento è un elemento separato. Disabilitiamo anche il monitor del filesystem
        # configurato da Git.
        return [self.executable, "--no-pager", "-c", "core.fsmonitor=false",
                "-C", str(self.repository), *arguments]

    def run(self, *arguments, allowed_statuses=(0,)):
        # Esegui un comando finito, senza shell. PIPE raccoglie stdout e stderr come byte.
        # check=False lascia a noi la scelta dei codici considerati accettabili.
        result = subprocess.run(self.command(*arguments), env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False)
        # Comunichiamo il sottocomando e il codice di uscita senza copiare nei risultati i
        # messaggi grezzi di Git. Per HEAD ammettiamo anche il caso di un repository senza
        # commit.
        if result.returncode not in allowed_statuses:
            raise ScanError(f"Git {arguments[0]} failed with status {result.returncode}.")
        # Restituiamo i byte originali: è chi chiama il metodo a decidere quando decodificare il
        # testo e quando tenere il contenuto binario.
        return result.stdout

    # Il decoratore rende possibile with git.object_reader() as read_object. Avviamo un solo
    # cat-file --batch e lo riusiamo per tutti gli hash richiesti.
    @contextmanager
    def object_reader(self):
        """One batch process; read each object's exact byte length, not lines."""
        # Conserviamo stderr in un file temporaneo: un eventuale messaggio lungo non può
        # bloccare il processo riempiendo una pipe che il lettore non sta svuotando.
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(self.command("cat-file", "--batch"),
                                       env=self.env, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=errors)

            # Funzione interna: usa il processo definito nel metodo esterno. Invia un
            # identificativo ASCII con newline; flush inoltra subito i byte a Git.
            def read_object(oid):
                process.stdin.write(oid.encode("ascii") + b"\n")
                process.stdin.flush()
                # La prima riga della risposta ha forma hash tipo dimensione. Verifichiamo che
                # sia una risposta completa per l'oggetto chiesto, invece di interpretare un
                # eventuale 'missing' come contenuto.
                header = process.stdout.readline().rstrip(b"\n").split()
                if len(header) != 3 or header[0].decode("ascii") != oid:
                    raise ScanError(f"Cannot read object {oid}.")
                # Il payload può contenere newline, byte NUL e dati binari: leggiamo esattamente
                # la dimensione dichiarata, poi il singolo newline che separa questa risposta
                # dalla successiva.
                size = int(header[2])
                content = process.stdout.read(size)
                separator = process.stdout.read(1)
                if len(content) != size or separator != b"\n":
                    raise ScanError(f"Truncated batch response for {oid}.")
                return content

            # yield consegna la funzione al blocco with. Alla sua uscita chiudiamo stdin e
            # aspettiamo Git. Un errore del processo interrompe la scansione.
            try:
                yield read_object
                process.stdin.close()
                if process.wait() != 0:
                    raise ScanError("Git object reader failed.")
            # Il finally si esegue anche dopo un'eccezione. Ferma un processo ancora attivo e
            # libera i flussi. Qui non viene eliminato alcun oggetto del repository.
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
                process.stdin.close()
                process.stdout.close()


# Questa dataclass è una scheda in memoria: non è il commit Git grezzo. L'hash del commit è la
# chiave esterna del dizionario commits. stash_message è solo un indizio, non una
# classificazione definitiva.
@dataclass
class Commit:
    tree: str
    parents: list[str]
    author: dict | None
    committer: dict | None
    stash_message: bool


# Decodifica per mostrare nomi e percorsi. replace conserva una rappresentazione leggibile anche
# con byte non validi; LookupError indica una codifica sconosciuta, per cui usiamo UTF-8. detect
# continua a lavorare sui byte.
def text(data, encoding="utf-8"):
    try:
        return data.decode(encoding, "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def headers_and_message(data):
    """Continuation lines (for example signatures) are not new headers."""
    # Nel commit o tag la prima riga vuota separa header e messaggio. partition si ferma al
    # primo doppio newline: i paragrafi del messaggio restano intatti.
    header, separator, message = data.partition(b"\n\n")
    # Ogni chiave contiene una lista: un commit di merge può avere più righe parent. Le righe
    # che iniziano con spazio sono continuazioni, per esempio di una firma, e qui non servono.
    fields = defaultdict(list)
    for line in header.split(b"\n"):
        if line and not line.startswith(b" ") and b" " in line:
            # Separiamo al primo spazio soltanto. Il valore di author può contenere altri spazi:
            # nome, email, timestamp e fuso restano insieme fino a identity.
            key, value = line.split(b" ", 1)
            fields[key].append(value)
    # Se il separatore manca, non inventiamo un messaggio: restituiamo un corpo vuoto.
    return fields, message if separator else b""


def identity(raw, encoding="utf-8"):
    # Interpreta un valore Git completo come Nome <email> secondi offset. fullmatch evita di
    # accettarne solo un pezzo; un'identità illeggibile diventa None e quindi null nel JSON.
    match = re.fullmatch(rb"(.*) <([^<>]*)> (-?\d+) ([+-]\d{4})", raw)
    if not match:
        return None
    # Dividi i quattro gruppi della regex. Un offset +0130 significa 90 minuti avanti rispetto a
    # UTC, non 130 minuti.
    name, email, seconds, offset = match.groups()
    timestamp = int(seconds)
    offset_text = offset.decode("ascii")
    minutes = int(offset_text[1:3]) * 60 + int(offset_text[3:])
    minutes *= -1 if offset_text.startswith("-") else 1
    # Converti il timestamp Unix mantenendo il fuso registrato. Se datetime non può
    # rappresentarlo, lasciamo date a None ma teniamo il timestamp originale e l'offset.
    try:
        date = datetime.fromtimestamp(timestamp, timezone(timedelta(minutes=minutes)))
        date = date.isoformat()
    except (ValueError, OverflowError, OSError):
        date = None
    # Questi campi descrivono l'identità registrata nel commit o tag. Non dimostrano chi
    # possiede una credenziale o chi l'ha generata.
    return {"name": text(name, encoding), "email": text(email, encoding),
            "date": date, "unix_timestamp": timestamp, "timezone": offset_text}


def parse_commit(data):
    # Ricava l'header tree necessario per la ricostruzione dei percorsi. Un commit senza tree
    # non può essere elaborato come una fotografia valida.
    fields, message = headers_and_message(data)
    if not fields[b"tree"]:
        raise ScanError("A stored commit has no root tree.")
    # La codifica dichiarata riguarda i metadati testuali. Per author e committer assenti
    # passiamo byte vuoti, che identity trasforma in None.
    encoding = text(fields.get(b"encoding", [b"utf-8"])[0], "ascii")
    author = identity(fields.get(b"author", [b""])[0], encoding)
    committer = identity(fields.get(b"committer", [b""])[0], encoding)
    # Crea l'istanza Commit con albero radice, genitori in ordine e due identità separate. Il
    # prefisso del messaggio è solo uno degli indizi per riconoscere uno stash.
    commit = Commit(text(fields[b"tree"][0], "ascii"),
                    [text(parent, "ascii") for parent in fields[b"parent"]],
                    author, committer, message.startswith((b"WIP on ", b"On ")))
    # Il chiamante riceve sia la scheda Commit sia i byte del messaggio: la prima serve per
    # attribuire le occorrenze, i secondi per cercare credenziali nel testo del commit.
    return commit, message


def path_record(path):
    # Conserva i byte originali del nome anche se non sono rappresentabili fedelmente in UTF-8.
    # path è per la lettura umana. Il campo Base64 permette di recuperare senza perdita anche
    # nomi con byte non UTF-8; non codifica il segreto trovato.
    return {"path": text(path),
            "path_bytes_base64": base64.b64encode(path).decode("ascii")}


def tree_entries(data, oid_bytes):
    """Raw tree records: mode SPACE name NUL binary-object-id."""
    # Leggiamo il formato binario di un tree isolato: modalità, spazio, nome, NUL, hash grezzo.
    # L'hash occupa 20 byte in SHA-1 o 32 in SHA-256; non è ancora la stringa esadecimale
    # stampata da Git.
    position = 0
    while position < len(data):
        # Cerca il separatore NUL partendo dalla voce corrente. Se manca o dopo di esso non ci
        # sono abbastanza byte per l'hash, il tree è malformato.
        end = data.find(b"\0", position)
        if end < 0 or end + 1 + oid_bytes > len(data):
            raise ScanError("Malformed stored tree.")
        # Estrai nome e hash. yield produce una voce alla volta; position salta il separatore e
        # tutti i byte dell'identificativo per raggiungere la voce successiva.
        mode, name = data[position:end].split(b" ", 1)
        oid = data[end + 1:end + 1 + oid_bytes].hex()
        yield text(mode, "ascii"), name, oid
        position = end + 1 + oid_bytes


# Pattern a byte per gli ID AWS con prefisso AKIA o ASIA. I controlli ai bordi evitano di
# catturare un frammento dentro un identificativo più lungo; il formato resta un indizio.
AWS_ID = re.compile(rb"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])")
# Per il secret AWS richiediamo anche il nome del campo. Il gruppo value cattura il valore, non
# il nome del campo o il segno di assegnazione.
AWS_SECRET = re.compile(
    rb"(?i)(?<![A-Za-z0-9_])aws_secret_access_key[\"']?\s*[:=]\s*[\"']?"
    rb"(?P<value>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")
# Riconosce il formato usato per i PAT classici di prova e una famiglia candidata di PAT fine-
# grained. Una corrispondenza non attesta che GitHub abbia emesso il token.
GITHUB = re.compile(
    rb"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{36}|"
    rb"github_pat_[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])")
# Per un PEM raccogliamo etichetta e corpo. Il backreference label richiede che BEGIN ed END
# abbiano la stessa etichetta; DOTALL permette al corpo di estendersi su più righe.
PRIVATE_KEY = re.compile(
    rb"-----BEGIN (?P<label>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    rb"[ \t]*\r?\n(?P<body>.*?)-----END (?P=label)-----", re.DOTALL)


def detect(data):
    """Yield type, byte offsets, a fingerprint and recognition details."""
    # Un generatore restituisce le corrispondenze una alla volta. Cerchiamo nei byte
    # dell'oggetto, quindi un token ASCII può essere trovato anche se il resto del file non è
    # testo UTF-8 valido.
    for kind, pattern in (("aws_access_key_id", AWS_ID),
                          ("aws_secret_access_key", AWS_SECRET),
                          ("github_token", GITHUB)):
        for match in pattern.finditer(data):
            # Per il campo AWS usiamo il gruppo value, mentre negli altri casi il gruppo 0
            # comprende tutta la corrispondenza. Le posizioni delimitano i byte riconosciuti.
            group = "value" if kind == "aws_secret_access_key" else 0
            # Calcoliamo subito l'impronta SHA-256. Passiamo a collect solo impronta, tipo,
            # posizioni e dettagli. I byte originali non vengono esportati come risultato.
            digest = hashlib.sha256(match.group(group)).hexdigest()
            yield kind, match.start(group), match.end(group), digest, {
                "validation": "pattern_only_not_provider_validated"}
    for match in PRIVATE_KEY.finditer(data):
        # Escludi le righe di metadati dei PEM legacy dal corpo Base64.
        lines = [line.strip() for line in match.group("body").splitlines()]
        body = b"".join(line for line in lines if line and b":" not in line)
        # Ricomponi e decodifica il corpo Base64. validate=True rifiuta caratteri non ammessi.
        # Un payload vuoto o non decodificabile non viene riportato.
        try:
            payload = base64.b64decode(body, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not payload:
            continue
        label = match.group("label")
        # Due blocchi PEM con la stessa etichetta e lo stesso contenuto decodificato hanno la
        # stessa impronta anche se il testo è diviso su righe diverse. Il separatore NUL
        # distingue i due campi.
        digest = hashlib.sha256(label + b"\0" + payload).hexdigest()
        yield "private_key", match.start(), match.end(), digest, {
            "validation": "base64_envelope_only_not_cryptographically_validated",
            "format": text(label, "ascii"),
            "payload_sha256": hashlib.sha256(payload).hexdigest()}


def reachability(oid, current, with_reflogs):
    # Controlla prima i riferimenti attuali e HEAD, poi l'insieme che include i reflog. Se
    # l'hash non compare in nessuno, può comunque esistere nell'inventario degli oggetti.
    if oid in current:
        return "current_refs_or_HEAD"
    if oid in with_reflogs:
        return "reflog_only"
    return "not_reachable_from_refs_or_reflogs"


def stash_contexts(commits):
    """A structural/message heuristic, explicitly labelled as a candidate."""
    # Uno stesso commit può essere associato a più indizi: per ogni hash accumuliamo un insieme
    # di etichette.
    contexts = defaultdict(set)
    for oid, commit in commits.items():
        # Richiediamo un messaggio tipico e 2 o 3 genitori. In uno stash, il primo genitore di W
        # è la base H; il secondo è l'index I, che ha H come unico genitore.
        if not commit.stash_message or len(commit.parents) not in (2, 3):
            continue
        base, index = commit.parents[:2]
        if index not in commits or commits[index].parents != [base]:
            continue
        # Le etichette sono candidate perché la forma è imitabile. Il terzo genitore, se
        # disponibile, può rappresentare i file non tracciati salvati con le opzioni
        # appropriate.
        contexts[oid].add("stash_worktree_candidate")
        contexts[index].add("stash_index_candidate")
        if len(commit.parents) == 3 and commit.parents[2] in commits:
            contexts[commit.parents[2]].add("stash_untracked_candidate")
    return contexts


def scan(repository, git_executable="git"):
    """Inspect stored objects. Match values stay out of the report."""
    # scan coordina la lettura. Identifichiamo directory Git, formato degli OID e presenza del
    # worktree. Il formato serve anche per leggere gli hash binari nei tree isolati.
    git = Git(repository, git_executable)
    git_dir = text(git.run("rev-parse", "--absolute-git-dir")).strip()
    object_format = text(git.run("rev-parse", "--show-object-format")).strip()
    if object_format not in ("sha1", "sha256"):
        raise ScanError(f"Unsupported object format: {object_format}")
    oid_bytes = 20 if object_format == "sha1" else 32
    bare = git.run("rev-parse", "--is-bare-repository").strip() == b"true"
    if not bare:
        # Parti dalla radice del worktree: anche i percorsi dell'index devono essere relativi a quella radice.
        root = text(git.run("rev-parse", "--show-toplevel")).rstrip("\r\n")
        git.repository = Path(root).resolve()
    # L'inventario è una lista di triple (hash, tipo, dimensione). cat-file include oggetti
    # loose, impacchettati e non raggiungibili. Non abbiamo ancora letto i contenuti né cercato
    # segreti.
    inventory = []
    for line in git.run("cat-file", "--batch-all-objects",
                        "--batch-check=%(objectname) %(objecttype) %(objectsize)").splitlines():
        oid, kind, size = line.split()
        inventory.append((oid.decode("ascii"), kind.decode("ascii"), int(size)))
    # Un repository appena inizializzato può non avere HEAD; gli altri errori di traversata vanno segnalati.
    head = git.run("rev-parse", "--verify", "--quiet", "HEAD", allowed_statuses=(0, 1)).strip()
    head_arguments = [head.decode("ascii")] if head else []
    # Queste due traversate servono soltanto per classificare i commit trovati. Non limitano gli
    # oggetti da leggere: uno stash rimosso può non comparire in nessuno dei due insiemi.
    current = set(git.run("rev-list", "--all", *head_arguments).decode("ascii").split())
    with_reflogs = set(git.run("rev-list", "--all", "--reflog").decode("ascii").split())
    # findings raggruppa per (tipo, impronta); commits indicizza i metadati per hash;
    # blob_locations ritrova le posizioni di un blob da arricchire dopo; direct_locations
    # raccoglie posizioni che sono già in messaggi di commit o tag.
    findings = {}
    commits = {}
    blob_locations = defaultdict(list)
    direct_locations = []

    # collect è interna a scan: usa i contenitori di questa scansione. Riceve il contenuto di un
    # oggetto o di un messaggio, chiama detect e trasforma ogni corrispondenza in una posizione
    # del report.
    def collect(oid, kind, content, tag=None):
        for secret_type, start, end, digest, details in detect(content):
            # L'impronta ricevuta da detect dipende dai byte canonici. La stessa stringa in due
            # blob diversi può avere una sola scheda con più posizioni.
            key = (secret_type, digest)
            # Crea la scheda solo al primo incontro. I dati dei commit e i percorsi possono
            # contenere informazioni personali. Il report va conservato in privato.
            if key not in findings:
                findings[key] = {
                    "id": secret_type + ":" + digest,
                    "type": secret_type,
                    "fingerprint_sha256": digest,
                    "details": details,
                    "locations": [],
                }
            # Gli offset sono a partire da zero; l'ultimo è escluso, come in content[start:end].
            # Il numero di riga parte da uno e si ottiene contando i newline precedenti. Per un
            # messaggio le coordinate partono dal suo corpo.
            location = {"object_oid": oid, "content_kind": kind,
                        "byte_start": start, "byte_end_exclusive": end,
                        "line_start": content.count(b"\n", 0, start) + 1,
                        "line_end": content.count(b"\n", 0, end - 1) + 1}
            # Per i blob conserviamo anche un indice per hash, così potremo aggiungere i
            # percorsi. Per i messaggi conserviamo una posizione diretta, con eventuali metadati
            # del tag.
            if kind == "blob":
                blob_locations[oid].append(location)
            else:
                if tag is not None:
                    location["tag"] = tag
                direct_locations.append(location)
            # È lo stesso dizionario location messo in due raccolte, non una copia. Arricchirlo
            # più avanti modifica anche ciò che finirà nel finding.
            findings[key]["locations"].append(location)

    # Prima passata sui contenuti. Il processo batch resta aperto anche per il successivo
    # ripiego sui tree isolati. I tree non vengono trattati come file da cercare con le regex.
    with git.object_reader() as read_object:
        for oid, kind, size in inventory:
            if kind not in ("blob", "commit", "tag"):
                continue
            # Leggi i byte dell'oggetto e confronta la dimensione con l'inventario. Un risultato
            # incoerente interrompe la scansione invece di produrre una conferma incompleta.
            data = read_object(oid)
            if len(data) != size:
                raise ScanError(f"Object {oid} changed during the scan.")
            # Blob: cerca in tutto il contenuto. Commit: separa gli header e conserva i
            # metadati, poi cerca nel messaggio. Tag annotato: cerca nel messaggio e registra il
            # tagger, se disponibile.
            if kind == "blob":
                collect(oid, "blob", data)
            elif kind == "commit":
                commit, message = parse_commit(data)
                commits[oid] = commit
                collect(oid, "commit_message", message)
            else:
                fields, message = headers_and_message(data)
                tag = {"name": text(fields.get(b"tag", [b""])[0]),
                       "target_oid": text(fields.get(b"object", [b""])[0], "ascii"),
                       "tagger": identity(fields.get(b"tagger", [b""])[0])}
                collect(oid, "tag_message", message, tag)

        # Ora che abbiamo tutti i commit, possiamo confrontarne i genitori per riconoscere
        # eventuali strutture da stash.
        contexts = stash_contexts(commits)

        # commit_record è una funzione interna che costruisce la parte comune delle occorrenze:
        # hash, autore, committer, contesto e raggiungibilità. Non ricostruisce da sola il nome
        # del file.
        def commit_record(oid):
            commit = commits[oid]
            return {"commit_oid": oid, "author": commit.author,
                    "committer": commit.committer,
                    "context": sorted(contexts.get(oid, {"commit_snapshot"})),
                    "reachability": reachability(oid, current, with_reflogs)}

        # Se W e I condividono un tree, l'elenco dei file si può riusare senza confondere i due commit.
        tree_cache = {}
        occurrences = defaultdict(list)
        # Per ogni tree radice distinto elenchiamo i percorsi ricorsivamente. -z termina le voci
        # con NUL, così uno spazio, un tab o un newline nel nome non spezza il record.
        if blob_locations:
            for oid, commit in sorted(commits.items()):
                if commit.tree not in tree_cache:
                    matches = []
                    listing = git.run("ls-tree", "-r", "-z", "--full-tree", commit.tree)
                    for entry in listing.split(b"\0"):
                        if not entry:
                            continue
                        # Il primo tab divide intestazione e nome. Confrontiamo l'hash del blob
                        # con quelli che contengono già una corrispondenza, quindi conserviamo
                        # soltanto i percorsi utili.
                        header, path = entry.split(b"\t", 1)
                        mode, kind, blob_oid = header.split()
                        blob_oid = blob_oid.decode("ascii")
                        if kind == b"blob" and blob_oid in blob_locations:
                            matches.append((blob_oid, path_record(path)))
                    tree_cache[commit.tree] = matches
                # Riusa i percorsi del tree per ogni commit che lo condivide, ma aggiungi
                # separatamente i metadati di quel commit. ** unisce in un nuovo dizionario i
                # campi del commit e quelli del percorso.
                for blob_oid, path in tree_cache[commit.tree]:
                    occurrences[blob_oid].append({**commit_record(oid), **path})

        # In un worktree esaminiamo anche l'index corrente. Una voce può dare il percorso di un
        # blob mai committato; stage indica lo stato Git della voce, non una data o una
        # versione.
        index_paths = defaultdict(list)
        if not bare and blob_locations:
            for entry in git.run("ls-files", "--stage", "-z").split(b"\0"):
                if entry:
                    header, path = entry.split(b"\t", 1)
                    mode, oid, stage = header.split()
                    oid = oid.decode("ascii")
                    if oid in blob_locations:
                        index_paths[oid].append({**path_record(path), "stage": int(stage)})

        # Senza un percorso da commit o index, conserva le voci dirette dei tree che sono rimasti.
        # Sottrai i blob per cui abbiamo già almeno una prova da commit o index. Solo per quelli
        # rimasti cerchiamo nei tree grezzi una voce diretta che punti al blob.
        unknown_paths = set(blob_locations) - set(occurrences) - set(index_paths)
        tree_evidence = defaultdict(list)
        if unknown_paths:
            for oid, kind, size in inventory:
                if kind == "tree":
                    # Il nome è relativo al tree specifico. Non sappiamo da questa singola voce
                    # come la directory fosse collegata alla radice, quindi non inventiamo un
                    # percorso completo.
                    for mode, name, child in tree_entries(read_object(oid), oid_bytes):
                        if child in unknown_paths:
                            tree_evidence[child].append({"tree_oid": oid,
                                "relative_entry": path_record(name),
                                "path_scope": "relative_to_this_tree_only"})

    # Completa le posizioni dei blob con tre liste di prove distinte. Se non ci sono dati,
    # defaultdict fornisce una lista vuota. Un blob senza percorso non viene scartato.
    for oid, locations in blob_locations.items():
        for location in locations:
            location.update(commit_occurrences=occurrences[oid],
                            index_paths=index_paths[oid], tree_entries=tree_evidence[oid])
    # Per una corrispondenza nel messaggio di un commit il contesto è il commit stesso. Il tag,
    # invece, è già stato associato al momento della lettura del suo messaggio.
    for location in direct_locations:
        if location["content_kind"] == "commit_message":
            location["commit"] = commit_record(location["object_oid"])

    # Ordina risultati e posizioni in modo ripetibile. Counter conta i finding per tipo; il
    # totale delle posizioni conta gli intervalli nei contenuti, non il numero di commit che
    # contengono quei blob.
    ordered = [findings[key] for key in sorted(findings)]
    for finding in ordered:
        finding["locations"].sort(key=lambda item: (item["object_oid"], item["byte_start"]))
    counts = Counter(item["type"] for item in ordered)
    # Restituisci un dizionario Python con versione dello schema, repository, ambito, riepilogo
    # e risultati. È main, non scan, a convertirlo in JSON e a scegliere dove scriverlo.
    return {"schema_version": 1, "scan_completed": True,
            "repository": {"path": str(git.repository), "git_dir": git_dir,
                           "object_format": object_format, "bare": bare},
            "scope": {"object_inventory": "all_stored_objects_including_configured_alternates",
                      "content": ["blobs", "commit_messages", "annotated_tag_messages"],
                      "index_paths": not bare, "working_tree_files": False,
                      "provider_validation": False, "values_included": False},
            "summary": {"objects_enumerated": len(inventory),
                        "objects_by_type": dict(sorted(Counter(kind for _, kind, _ in inventory).items())),
                        "unique_findings": len(ordered), "findings_by_type": dict(sorted(counts.items())),
                        "content_locations": sum(len(item["locations"]) for item in ordered)},
            "findings": ordered}


def main(argv=None):
    # Il repository è obbligatorio. --output sceglie un nuovo file. --git permette di indicare
    # un eseguibile specifico.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="Local worktree or bare repository directory")
    parser.add_argument("--output", type=Path, help="Write JSON to a new file (refuse to overwrite)")
    parser.add_argument("--git", default="git", help="Git executable name or full path")
    args = parser.parse_args(argv)
    # Esegui l'analisi e serializza il risultato. ensure_ascii usa escape per i caratteri non
    # ASCII: il JSON è comunque leggibile come UTF-8 ed è semplice da passare ad altri
    # strumenti.
    try:
        report = scan(args.repository, args.git)
        rendered = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        if args.output:
            # Fail on existing paths, including symlinks. Use private Unix permissions.
            # La modalità x rifiuta di sovrascrivere un file esistente. Su Unix il nuovo file è
            # riservato al proprietario.
            with open(args.output, "x", encoding="utf-8", newline="\n",
                      opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
                stream.write(rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    # In caso di errore operativo scrivi un JSON di errore e restituisci 1. Un successo
    # restituisce 0 anche se non ci sono credenziali. Errori di sintassi CLI sono gestiti
    # separatamente da argparse.
    except (ScanError, OSError, ValueError) as error:
        sys.stdout.write(json.dumps({"error": str(error), "scan_completed": False}) + "\n")
        return 1


# Esegui main solo quando si avvia il file come script. Se i test importano scan o detect, la
# scansione non parte automaticamente.
if __name__ == "__main__":
    raise SystemExit(main())
