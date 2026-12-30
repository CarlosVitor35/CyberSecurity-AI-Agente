"""Autenticação segura: consulta parametrizada e senha armazenada como hash.

Por que o código original era vulnerável:
    query = f"SELECT ... username = '{usuario}' AND password = '{senha}'"

Aqui a entrada do usuário era interpolada diretamente no SQL, então qualquer
apóstrofo alterava a estrutura da consulta (SQL Injection) e permitia entrar
sem saber a senha. A correção usa:

1. Query parametrizada ('?') -- o valor é enviado ao SQLite como DADO, nunca
   como parte do comando SQL.
2. Senha com hash lento (PBKDF2-HMAC-SHA256, 600 mil iterações) e salt por
   senha -- o banco não guarda a senha em texto puro.
3. Comparação em tempo constante (hmac.compare_digest).
4. Resposta genérica para falha, sem revelar se o usuário existe.

Importante: o banco precisa conter hashes, não senhas em texto puro. Gere
com hash_senha("senha_real") e grave o resultado na coluna password.
"""

import hashlib
import hmac
import secrets
import sqlite3

BANCO = "banco_de_dados.db"

# OWASP recomenda no mínimo 600.000 iterações de PBKDF2-HMAC-SHA256.
ITERACOES = 600_000
TAMANHO_CHAVE = 32
NOME_ALGORITMO = "pbkdf2_sha256"

MAX_USUARIO = 150
MAX_SENHA = 1024

ACESSO_PERMITIDO = "Acesso Permitido!"
ACESSO_NEGADO = "Acesso Negado."


def hash_senha(senha):
    """Gera o hash de armazenamento: pbkdf2_sha256$iteracoes$salt$hash.

    O salt é aleatório por senha, então duas senhas iguais geram hashes
    diferentes e um dicionário de hashes pré-calculados não funciona.
    """
    if not isinstance(senha, str):
        raise TypeError("senha deve ser texto")
    if not senha:
        raise ValueError("senha vazia")

    salt = secrets.token_bytes(16)
    chave = hashlib.pbkdf2_hmac(
        "sha256",
        senha.encode("utf-8"),
        salt,
        ITERACOES,
        dklen=TAMANHO_CHAVE,
    )
    return f"{NOME_ALGORITMO}${ITERACOES}${salt.hex()}${chave.hex()}"


def verificar_senha(senha, hash_armazenado):
    """Compara a senha com o hash usando comparação constante em tempo."""
    if not isinstance(senha, str) or not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes, salt_hex, hash_hex = hash_armazenado.split("$")
        if algoritmo != NOME_ALGORITMO:
            return False

        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(hash_hex)
        calculado = hashlib.pbkdf2_hmac(
            "sha256",
            senha.encode("utf-8"),
            salt,
            int(iteracoes),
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


def fazer_login(usuario, senha):
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return ACESSO_NEGADO
    if not usuario or not senha:
        return ACESSO_NEGADO
    if len(usuario) > MAX_USUARIO or len(senha) > MAX_SENHA:
        return ACESSO_NEGADO

    conexao = sqlite3.connect(BANCO)
    conexao.row_factory = sqlite3.Row
    try:
        cursor = conexao.cursor()
        # '?' é placeholder: o driver envia o valor como DADO, não como SQL.
        # Nenhum caractere do usuário pode quebrar a estrutura da query.
        cursor.execute(
            "SELECT id, password FROM usuarios WHERE username = ?",
            (usuario,),
        )
        linha = cursor.fetchone()
    finally:
        conexao.close()

    if linha is None:
        # Custa o mesmo que uma verificação real, sem revelar usuário inexistente.
        verificar_senha(senha, _HASH_FICTICIO)
        return ACESSO_NEGADO

    if not verificar_senha(senha, linha["password"]):
        return ACESSO_NEGADO

    return ACESSO_PERMITIDO