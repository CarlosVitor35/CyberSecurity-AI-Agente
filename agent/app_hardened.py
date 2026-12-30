"""Login com consulta parametrizada, hash PBKDF2 e limite de tentativas.

Versão endurecida de agent/app.py. Principais mudanças:

1. O número de iterações do hash é validado (mínimo e máximo) antes de
   calcular, para não aceitar hashes fracos nem causar consumo de CPU.
2. Falhas de login são limitadas por usuário/IP, com bloqueio temporário.
3. O limite é em memória: só funciona com um processo. Em produção com
   vários servidores ou workers, use Redis ou outro store compartilhado.
4. Falhas são registradas em log sem senha e sem hash.
5. A consulta usa LIMIT 1; a tabela deve ter username UNIQUE.

O banco precisa conter hashes gerados por hash_senha(), nunca senhas em
texto puro. Gere com hash_senha("senha_real") e grave o resultado na
coluna password.
"""

import hashlib
import hmac
import logging
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque

BANCO = "banco_de_dados.db"

NOME_ALGORITMO = "pbkdf2_sha256"
ITERACOES = 600_000
ITERACOES_MIN = 600_000
ITERACOES_MAX = 2_000_000
TAMANHO_CHAVE = 32
SALT_MIN = 16
SALT_MAX = 64
HASH_MIN = 16
HASH_MAX = 64

MAX_USUARIO = 150
MAX_SENHA = 1024

ACESSO_PERMITIDO = "Acesso Permitido!"
ACESSO_NEGADO = "Acesso Negado."

log = logging.getLogger("seguranca")


def hash_senha(senha):
    """Gera pbkdf2_sha256$iteracoes$salt$hash.

    O salt é aleatório por senha (16 bytes), então duas senhas iguais
    geram hashes diferentes e um dicionário de hashes pré-calculados
    não funciona diretamente.
    """
    if not isinstance(senha, str):
        raise TypeError("senha deve ser texto")
    if not senha:
        raise ValueError("senha vazia")
    if len(senha) > MAX_SENHA:
        raise ValueError("senha muito longa")

    salt = secrets.token_bytes(SALT_MIN)
    chave = hashlib.pbkdf2_hmac(
        "sha256",
        senha.encode("utf-8"),
        salt,
        ITERACOES,
        dklen=TAMANHO_CHAVE,
    )
    return f"{NOME_ALGORITMO}${ITERACOES}${salt.hex()}${chave.hex()}"


def verificar_senha(senha, hash_armazenado):
    """Compara a senha com o hash usando comparação em tempo constante.

    O custo (número de iterações) é validado antes de calcular: um hash
    malicioso ou corrompido não pode diminuir a força nem travar a CPU.
    """
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False
    if len(senha) > MAX_SENHA:
        return False

    try:
        algoritmo, iteracoes, salt_hex, hash_hex = hash_armazenado.split("$")
        if algoritmo != NOME_ALGORITMO:
            return False

        iteracoes = int(iteracoes)
        if not (ITERACOES_MIN <= iteracoes <= ITERACOES_MAX):
            return False

        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(hash_hex)
        if not (SALT_MIN <= len(salt) <= SALT_MAX):
            return False
        if not (HASH_MIN <= len(esperado) <= HASH_MAX):
            return False

        calculado = hashlib.pbkdf2_hmac(
            "sha256",
            senha.encode("utf-8"),
            salt,
            iteracoes,
            dklen=len(esperado),
        )
    except (ValueError, TypeError):
        return False

    # compare_digest evita que o tempo de resposta revele quantos bytes
    # do hash conferem (timing attack).
    return hmac.compare_digest(calculado, esperado)


# Hash fictício de uma senha aleatória: usado para equalizar o tempo de
# resposta quando o usuário não existe, sem vazar se a conta está cadastrada.
_HASH_FICTICIO = hash_senha(secrets.token_urlsafe(32))


class LimiteTentativas:
    """Contador simples em memória por (usuário, IP).

    - máximo de falhas dentro de uma janela;
    - bloqueio temporário após atingir o máximo;
    - sucesso limpa o contador da chave.

    Em memória, o limite não é compartilhado entre processos. Para vários
    servidores ou workers, use Redis (ou similar) com a mesma lógica.
    """

    def __init__(self, maximo=5, janela_seg=900, bloqueio_seg=900, tamanho_max=10_000):
        self.maximo = maximo
        self.janela_seg = janela_seg
        self.bloqueio_seg = bloqueio_seg
        self.tamanho_max = tamanho_max
        self._falhas = defaultdict(deque)
        self._bloqueado_ate = {}
        self._lock = threading.Lock()

    @staticmethod
    def _chave(usuario, ip):
        ip_txt = str(ip) if ip else "desconhecido"
        return f"{usuario.casefold()}|{ip_txt}"

    def permitido(self, usuario, ip):
        agora = time.monotonic()
        chave = self._chave(usuario, ip)
        with self._lock:
            if agora < self._bloqueado_ate.get(chave, 0):
                return False
            fila = self._falhas.get(chave)
            if fila:
                while fila and agora - fila[0] > self.janela_seg:
                    fila.popleft()
                if not fila:
                    self._falhas.pop(chave, None)
            if len(self._falhas) > self.tamanho_max:
                self._limpar_expirados(agora)
            return True

    def registrar_falha(self, usuario, ip):
        agora = time.monotonic()
        chave = self._chave(usuario, ip)
        with self._lock:
            fila = self._falhas[chave]
            fila.append(agora)
            while fila and agora - fila[0] > self.janela_seg:
                fila.popleft()
            if len(fila) >= self.maximo:
                self._bloqueado_ate[chave] = agora + self.bloqueio_seg
                self._falhas.pop(chave, None)

    def registrar_sucesso(self, usuario, ip):
        chave = self._chave(usuario, ip)
        with self._lock:
            self._falhas.pop(chave, None)
            self._bloqueado_ate.pop(chave, None)

    def _limpar_expirados(self, agora):
        for chave, fila in list(self._falhas.items()):
            while fila and agora - fila[0] > self.janela_seg:
                fila.popleft()
            if not fila:
                self._falhas.pop(chave, None)
        for chave, bloqueado_ate in list(self._bloqueado_ate.items()):
            if bloqueado_ate <= agora:
                self._bloqueado_ate.pop(chave, None)


_limite = LimiteTentativas()


def fazer_login(usuario, senha, ip=None):
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return ACESSO_NEGADO
    if not usuario or not senha:
        return ACESSO_NEGADO
    if len(usuario) > MAX_USUARIO or len(senha) > MAX_SENHA:
        return ACESSO_NEGADO

    if not _limite.permitido(usuario, ip):
        log.warning("login bloqueado usuario=%s ip=%s", usuario, ip)
        return ACESSO_NEGADO

    conexao = sqlite3.connect(BANCO)
    conexao.row_factory = sqlite3.Row
    try:
        cursor = conexao.cursor()
        # '?' é placeholder: o driver envia o valor como DADO, não como SQL.
        # Nenhum caractere do usuário pode quebrar a estrutura da query.
        cursor.execute(
            "SELECT password FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        linha = cursor.fetchone()
    except sqlite3.Error:
        log.exception("erro ao consultar usuário")
        return ACESSO_NEGADO
    finally:
        conexao.close()

    if linha is None:
        # Custa o mesmo que uma verificação real, sem revelar usuário inexistente.
        verificar_senha(senha, _HASH_FICTICIO)
        _limite.registrar_falha(usuario, ip)
        log.warning("login falhou usuario=inexistente ip=%s", ip)
        return ACESSO_NEGADO

    if not verificar_senha(senha, linha["password"]):
        _limite.registrar_falha(usuario, ip)
        log.warning("login falhou usuario=%s ip=%s", usuario, ip)
        return ACESSO_NEGADO

    _limite.registrar_sucesso(usuario, ip)
    return ACESSO_PERMITIDO