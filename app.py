"""CuidarBem - busca de profissionais da saúde para cuidado de pessoas acamadas.

Rodar:
    pip install flask
    export SECRET_KEY="uma-chave-longa-e-aleatoria"
    export ADMIN_EMAIL="seu@email.com"   # quem acessa a aba de revisão
    python app.py   ->  http://127.0.0.1:5000
"""
import base64
import hashlib
import json
import os
import re
import secrets
import smtplib
import sqlite3
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template_string,
                   request, send_from_directory, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)  # links https corretos atrás de ngrok/hospedagem
app.secret_key = os.environ.get("SECRET_KEY", "troque-esta-chave")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # fotos até 5 MB

DB = "cuidarbem.db"
UPLOADS = "uploads_privados"  # NÃO servir como pasta estática
os.makedirs(UPLOADS, exist_ok=True)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").lower()

SERVICOS = ["Banho no leito", "Higiene íntima", "Troca de fraldas",
            "Mudança de decúbito", "Alimentação / sonda",
            "Aplicação de medicações", "Curativos",
            "Aferição de sinais vitais", "Companhia e acompanhamento"]
MED = "Aplicação de medicações"
TIPOS = ["Médico(a)", "Enfermeiro(a)", "Técnico(a) de enfermagem",
         "Cuidador(a)", "Fisioterapeuta"]
CONSELHO = {"Médico(a)": "CRM", "Enfermeiro(a)": "COREN",
            "Técnico(a) de enfermagem": "COREN", "Fisioterapeuta": "CREFITO"}
PODE_MEDICAR = {"Médico(a)", "Enfermeiro(a)", "Técnico(a) de enfermagem"}
UFS = ("AC|AL|AP|AM|BA|CE|DF|ES|GO|MA|MT|MS|MG|PA|PB|PR|PE|PI|RJ|RN|RS|RO|RR|"
       "SC|SP|SE|TO")
RX_REGISTRO = re.compile(rf"^\d{{3,7}}/({UFS})$", re.I)  # ex.: 123456/SP


# ---------------------------------------------------------------- banco
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def fechar(_):
    d = g.pop("db", None)
    if d:
        d.close()


def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          papel TEXT NOT NULL CHECK(papel IN ('familia','profissional')),
          nome TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
          senha_hash TEXT NOT NULL, telefone TEXT NOT NULL, cidade TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS familias(
          user_id INTEGER PRIMARY KEY REFERENCES users(id),
          paciente TEXT, necessidades TEXT, obs TEXT);
        CREATE TABLE IF NOT EXISTS profissionais(
          user_id INTEGER PRIMARY KEY REFERENCES users(id),
          tipo TEXT NOT NULL, registro TEXT, servicos TEXT NOT NULL,
          valor TEXT, sobre TEXT, foto TEXT,
          status TEXT NOT NULL DEFAULT 'sem_foto',
          motivo TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS reset_tokens(
          token_hash TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL REFERENCES users(id),
          expira_em TEXT NOT NULL);
        """)


# ------------------------------------------------------------ utilidades
def usuario_atual():
    uid = session.get("uid")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def enviar_email(destino, assunto, corpo):
    """Envia por SMTP se SMTP_HOST estiver configurado; senão mostra no terminal."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"\n[E-MAIL SIMULADO] Para: {destino}\nAssunto: {assunto}\n{corpo}\n")
        return
    try:
        msg = EmailMessage()
        msg["From"] = os.environ.get("SMTP_FROM", os.environ["SMTP_USER"])
        msg["To"] = destino
        msg["Subject"] = assunto
        msg.set_content(corpo)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587"))) as srv:
            srv.starttls()
            srv.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
            srv.send_message(msg)
    except Exception as e:
        print("Falha ao enviar e-mail:", e)


def login_necessario(f):
    @wraps(f)
    def w(*a, **k):
        if not usuario_atual():
            flash("Faça login para continuar.")
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def admin_necessario(f):
    @wraps(f)
    @login_necessario
    def w(*a, **k):
        u = usuario_atual()
        if not ADMIN_EMAIL or u["email"].lower() != ADMIN_EMAIL:
            abort(403)
        return f(*a, **k)
    return w


def erro_registro(tipo, registro):
    """Valida só o FORMATO (número/UF). Não consulta o conselho."""
    c = CONSELHO.get(tipo)
    if not c:
        return None
    if not registro:
        return f"Informe o número do {c}."
    if not RX_REGISTRO.match(registro):
        return f"{c} inválido. Use o formato número/UF, ex.: 123456/SP."
    return None


def salvar_foto(arquivo):
    """Guarda a foto da carteira fora da pasta pública. Retorna o nome."""
    ext = os.path.splitext(arquivo.filename or "")[1].lower()
    if ext not in (".jpg", ".jpeg", ".png"):
        raise ValueError("Envie a foto em JPG ou PNG.")
    cabecalho = arquivo.stream.read(8)
    arquivo.stream.seek(0)
    if not (cabecalho.startswith(b"\xff\xd8") or cabecalho.startswith(b"\x89PNG")):
        raise ValueError("O arquivo não parece ser uma imagem válida.")
    nome = secrets.token_hex(16) + ext
    arquivo.save(os.path.join(UPLOADS, nome))
    return nome


# ------------------------------------------------------------- templates
ICONE_192 = """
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
QmCC
"""
ICONE_512 = """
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
v9gsdqARyA6JAAAAAElFTkSuQmCC
"""

FUNDO = '''url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='90' height='90'><rect x='19' y='10' width='6' height='22' rx='2' fill='%2316a34a' fill-opacity='.16'/><rect x='11' y='18' width='22' height='6' rx='2' fill='%2316a34a' fill-opacity='.16'/><path d='M65 74 C52 63 54 53 60 53 C63 53 65 55 65 58 C65 55 67 53 70 53 C76 53 78 63 65 74Z' fill='%23ef4444' fill-opacity='.14'/></svg>")'''
BANNER = """<svg viewBox="0 0 400 112" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<rect x="0" y="100" width="400" height="12" rx="6" fill="#ffffff" fill-opacity=".25"/>
<rect x="150" y="66" width="214" height="14" rx="6" fill="#a7f3d0"/>
<rect x="150" y="80" width="8" height="22" fill="#6ee7b7"/><rect x="356" y="80" width="8" height="22" fill="#6ee7b7"/>
<rect x="144" y="40" width="10" height="42" rx="4" fill="#6ee7b7"/>
<rect x="160" y="52" width="38" height="12" rx="6" fill="#ffffff"/>
<circle cx="178" cy="48" r="11" fill="#f5c6a5"/><path d="M167 46 Q178 32 189 46 Q178 40 167 46Z" fill="#6b4423"/>
<rect x="190" y="52" width="164" height="16" rx="8" fill="#60a5fa"/>
<circle cx="100" cy="26" r="13" fill="#f5c6a5"/><path d="M86 24 Q100 6 114 24 Q100 16 86 24Z" fill="#3b2a1a"/>
<rect x="80" y="40" width="40" height="52" rx="10" fill="#ffffff"/>
<rect x="97" y="54" width="6" height="18" rx="2" fill="#16a34a"/><rect x="91" y="60" width="18" height="6" rx="2" fill="#16a34a"/>
<rect x="86" y="90" width="12" height="12" rx="3" fill="#1e3a8a"/><rect x="102" y="90" width="12" height="12" rx="3" fill="#1e3a8a"/>
<path d="M118 50 L158 56" stroke="#ffffff" stroke-width="9" stroke-linecap="round"/>
<circle cx="161" cy="57" r="5" fill="#f5c6a5"/>
<path d="M90 42 Q100 70 110 42" fill="none" stroke="#0f766e" stroke-width="3"/><circle cx="100" cy="72" r="4" fill="#0f766e"/>
<path d="M260 30 C248 19 250 9 256 9 C259 9 260 11 260 14 C260 11 262 9 265 9 C271 9 273 19 260 30Z" fill="#fecaca"/>
<rect x="318" y="14" width="6" height="20" rx="2" fill="#ffffff"/><rect x="311" y="21" width="20" height="6" rx="2" fill="#ffffff"/>
</svg>"""

BASE = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#16a34a">
<link rel="icon" href="/icone-192.png">
<link rel="apple-touch-icon" href="/icone-192.png">
<title>CuidarBem</title>
<style>
body{font:19px/1.5 system-ui,sans-serif;background:@@FUNDO@@,linear-gradient(135deg,#d1fae5,#cffafe 50%,#dbeafe) fixed;color:#14302b;margin:0}
main{max-width:900px;margin:auto;padding:20px 20px}
h1{font-size:30px;margin:8px 0}h2{font-size:27px;margin:0 0 12px}
nav{display:flex;gap:18px;flex-wrap:wrap;margin-bottom:16px}
a{color:#0f766e}.card{background:#fff;border:1px solid #d6e2df;border-radius:16px;padding:24px;margin-bottom:16px}
label{display:block;font-weight:600;font-size:21px;margin:16px 0 6px}
input,select,textarea{width:100%;padding:12px 14px;border:1px solid #d6e2df;border-radius:8px;font:inherit;font-size:21px;box-sizing:border-box}
.chk label{display:inline-flex;gap:8px;font-weight:400;font-size:19px;margin:3px 10px 3px 0}.chk input{width:auto}
button,.btn{-webkit-appearance:none;appearance:none;opacity:1;background:#16a34a;color:#ffffff;border:0;border-radius:10px;padding:12px 18px;font:inherit;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block;margin-top:14px;box-shadow:0 2px 6px rgba(0,0,0,.25)}
@media(max-width:600px){button{width:100%}}
.barra{position:sticky;bottom:0;z-index:10;background:#fff;padding:8px 0;margin-top:8px;border-top:1px solid #d6e2df}
.barra button{margin-top:0;width:100%}
.sv{border-radius:8px;padding:8px 18px;font-size:14px;font-weight:600;width:auto!important}
.tag{font-size:12px;border:1px solid #d6e2df;border-radius:12px;padding:2px 8px;margin-right:4px;display:inline-block}
.ok{color:#0f766e;border-color:#0f766e}.msg{position:fixed;top:12px;left:50%;transform:translateX(-50%);width:90%;max-width:520px;z-index:20;box-sizing:border-box;background:#fef3c7;color:#78350f;padding:12px 14px;border-radius:10px;box-shadow:0 4px 12px rgba(0,0,0,.25);font-weight:600}
.msg.ok{background:#d1fae5;color:#065f46}
.mut{color:#5a6f6a;font-size:17px}
.banner{background:linear-gradient(90deg,#0f766e,#16a34a);border-radius:16px;padding:8px 16px;margin:6px 0 14px;display:flex;align-items:center;gap:16px;color:#fff;box-shadow:0 4px 12px rgba(0,0,0,.18)}
.banner svg{width:230px;max-width:42%;height:auto;flex:none}
.banner b{font-size:26px}.banner span{display:block;font-size:16px;opacity:.95}
</style></head><body><main>
<div class="banner">@@BANNER@@<div><b>CuidarBem</b><span>Cuidado com carinho para quem mais precisa</span></div></div>
<nav><a href="{{ url_for('busca') }}">Buscar</a>
{% if u %}<a href="{{ url_for('perfil') }}">Meu perfil</a>
{% if admin %}<a href="{{ url_for('admin') }}">Revisão</a>{% endif %}
<a href="{{ url_for('sair') }}">Sair ({{ u['nome'] }})</a>
{% else %}<a href="{{ url_for('cadastro', papel='familia') }}">Sou família</a>
<a href="{{ url_for('esqueci') }}" style="white-space:nowrap"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#0f766e" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-4px"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3M14 9l2 2"/></svg> Redefinir senha</a>
<a href="{{ url_for('cadastro', papel='profissional') }}">Sou profissional</a>
<a href="{{ url_for('login') }}">Entrar</a>{% endif %}</nav>
{% for c,m in get_flashed_messages(with_categories=true) %}<div class="msg {{ c }}">{{ m }}</div>{% endfor %}
@@BODY@@
</main><script>if("serviceWorker" in navigator)navigator.serviceWorker.register("/sw.js");setTimeout(function(){document.querySelectorAll(".msg").forEach(function(e){e.style.display="none"})},5000)</script></body></html>"""
BASE = BASE.replace("@@FUNDO@@", FUNDO).replace("@@BANNER@@", BANNER)


def pagina(corpo, **ctx):
    u = usuario_atual()
    admin = bool(u and ADMIN_EMAIL and u["email"].lower() == ADMIN_EMAIL)
    return render_template_string(BASE.replace("@@BODY@@", corpo),
                                  u=u, admin=admin, **ctx)


T_BUSCA = """
<form class="card" method="get">
<label>Serviço</label><select name="servico"><option value="">Qualquer</option>
{% for s in servicos %}<option {{ 'selected' if s==f.servico }}>{{ s }}</option>{% endfor %}</select>
<label>Cidade / bairro</label><input name="cidade" value="{{ f.cidade }}">
<label>Tipo de profissional</label><select name="tipo"><option value="">Todos</option>
{% for t in tipos %}<option {{ 'selected' if t==f.tipo }}>{{ t }}</option>{% endfor %}</select>
<button>Buscar</button></form>
{% for p in lista %}<div class="card">
<strong>{{ p['nome'] }}</strong>
{% if p['status']=='aprovado' %}<span class="tag ok">✔ Verificado</span>{% endif %}
<div class="mut">{{ p['tipo'] }} · {{ p['cidade'] }}{% if p['valor'] %} · {{ p['valor'] }}{% endif %}</div>
<p>{% for s in p['servicos'].split(',') %}<span class="tag">{{ s }}</span>{% endfor %}</p>
{% if p['sobre'] %}<p class="mut">{{ p['sobre'] }}</p>{% endif %}
{% if p['registro'] %}<div class="mut">Registro: {{ p['registro'] }}
({{ 'confirmado pela equipe' if p['status']=='aprovado' else 'formato validado, não confirmado no conselho' }})</div>{% endif %}
{% if u %}<a class="btn" target="_blank" rel="noopener" href="https://wa.me/55{{ p['telefone']|replace('+55','')|select('in','0123456789')|join('') }}">Chamar no WhatsApp</a>
{% else %}<p class="mut">Entre ou cadastre-se para ver o contato.</p>{% endif %}
</div>{% else %}<div class="card mut">Nenhum profissional encontrado.</div>{% endfor %}
"""

T_CADASTRO = """
<form class="card" method="post" enctype="multipart/form-data">
<h2>{{ 'Cadastro de profissional da saúde' if papel=='profissional' else 'Cadastro de família / paciente' }}</h2>
<label>Nome</label><input name="nome" required value="{{ d.get('nome','') }}">
<label>E-mail</label><input name="email" type="email" required value="{{ d.get('email','') }}">
<label>Senha (mín. 8 caracteres)</label><input name="senha" type="password" minlength="8" required>
<label>WhatsApp</label><input name="telefone" required value="{{ d.get('telefone','') }}">
<label>Cidade / bairro</label><input name="cidade" required value="{{ d.get('cidade','') }}">
{% if papel=='profissional' %}
<label>Profissão</label><select name="tipo">{% for t in tipos %}<option {{ 'selected' if t==d.get('tipo') }}>{{ t }}</option>{% endfor %}</select>
<label>Registro no conselho (CRM, COREN, CREFITO) — ex.: 123456/SP</label><input name="registro" value="{{ d.get('registro','') }}">
<label>Serviços oferecidos</label><div class="chk">{% for s in servicos %}<label><input type="checkbox" name="servicos" value="{{ s }}">{{ s }}</label>{% endfor %}</div>
<p class="mut">Aplicação de medicações: somente médicos, enfermeiros e técnicos de enfermagem.</p>
<label>Valor (opcional)</label><input name="valor">
<label>Sobre você</label><textarea name="sobre" rows="3"></textarea>
<label>Foto da carteira profissional (com foto) — JPG ou PNG</label>
<input type="file" name="foto" accept="image/*" capture="environment">
<label style="font-weight:400"><input type="checkbox" name="consentimento" style="width:auto"> Autorizo o uso desta foto apenas para verificar minha identidade (LGPD). Ela não aparece no perfil público.</label>
{% else %}
<label>Nome da pessoa cuidada</label><input name="paciente">
<label>Necessidades de cuidado</label><div class="chk">{% for s in servicos %}<label><input type="checkbox" name="necessidades" value="{{ s }}">{{ s }}</label>{% endfor %}</div>
<label>Observações</label><textarea name="obs" rows="3"></textarea>
{% endif %}
<div class="barra"><button type="submit" class="sv">Salvar cadastro</button></div></form>
"""

T_LOGIN = """<form class="card" method="post"><h2>Entrar</h2>
<label>E-mail</label><input name="email" type="email" required>
<label>Senha</label><input name="senha" type="password" required>
<div class="barra"><button type="submit" class="sv">Entrar</button></div></form>"""

T_SUCESSO = """<div class="card" style="text-align:center;padding:24px 12px">
<div style="font-size:44px">✅</div>
<h2 style="color:#15803d">Cadastro com sucesso!</h2>
<p class="mut">{% if prof %}Seu cadastro foi salvo. Sua foto da carteira será analisada pela equipe.{% else %}Seu cadastro foi salvo. Agora você já pode buscar profissionais.{% endif %}</p>
<a href="{{ destino }}" class="btn sv" style="margin-top:8px">{{ 'Ver meu perfil' if prof else 'Buscar profissionais' }}</a>
</div>"""

T_ESQUECI = """<form class="card" method="post"><h2>Esqueci minha senha</h2>
<p class="mut">Digite o e-mail do seu cadastro. Enviaremos um link para criar uma nova senha.</p>
<label>E-mail</label><input name="email" type="email" required>
<div class="barra"><button type="submit" class="sv">Enviar link</button></div></form>
<p style="text-align:center"><a href="{{ url_for('login') }}">Voltar para entrar</a></p>"""

T_REDEFINIR = """<form class="card" method="post"><h2>Criar nova senha</h2>
<label>Nova senha (mínimo 8 caracteres)</label><input name="senha" type="password" minlength="8" required>
<label>Repita a nova senha</label><input name="senha2" type="password" minlength="8" required>
<div class="barra"><button type="submit" class="sv">Salvar nova senha</button></div></form>"""

T_PERFIL = """<div class="card"><h2>{{ u['nome'] }}</h2>
{% if p %}<p>Verificação:
{% if p['status']=='aprovado' %}<span class="tag ok">✔ Identidade verificada</span>
{% elif p['status']=='pendente' %}em análise
{% elif p['status']=='reprovado' %}recusada{% if p['motivo'] %} ({{ p['motivo'] }}){% endif %}: envie uma nova foto.
{% else %}envie a foto da carteira.{% endif %}</p>
{% if p['status']!='aprovado' %}<form method="post" enctype="multipart/form-data">
<input type="file" name="foto" accept="image/*" capture="environment" required>
<label style="font-weight:400"><input type="checkbox" name="consentimento" style="width:auto"> Autorizo o uso da foto apenas para verificar minha identidade (LGPD).</label>
<button>Enviar foto</button></form>{% endif %}
{% else %}<p class="mut">Cadastro de família ativo. Use a aba Buscar para encontrar profissionais.</p>{% endif %}</div>"""

T_ADMIN = """<h2>Verificações de identidade</h2>
{% for v in lista %}<div class="card"><strong>{{ v['nome'] }}</strong>
<div class="mut">{{ v['tipo'] }} · {{ v['registro'] }} · status: {{ v['status'] }}</div>
<img src="{{ url_for('foto', uid=v['user_id']) }}" alt="Carteira" style="width:100%;border-radius:10px;margin-top:8px">
<form method="post" action="{{ url_for('decidir', uid=v['user_id']) }}">
<input name="motivo" placeholder="Motivo da recusa (obrigatório para recusar)">
<button name="acao" value="aprovado">Aprovar</button>
<button name="acao" value="reprovado" style="background:#b91c1c">Recusar</button></form></div>
{% else %}<div class="card mut">Nenhum envio ainda.</div>{% endfor %}"""


# ---------------------------------------------------------------- rotas
@app.get("/")
@login_necessario
def busca():
    f = {k: request.args.get(k, "").strip() for k in ("servico", "cidade", "tipo")}
    q = ("SELECT u.nome,u.telefone,u.cidade,p.* FROM profissionais p "
         "JOIN users u ON u.id=p.user_id WHERE 1=1")
    a = []
    if f["servico"]:
        q += " AND (',' || p.servicos || ',') LIKE ?"
        a.append(f"%,{f['servico']},%")
    if f["tipo"]:
        q += " AND p.tipo=?"
        a.append(f["tipo"])
    if f["cidade"]:
        q += " AND u.cidade LIKE ?"
        a.append(f"%{f['cidade']}%")
    q += " ORDER BY (p.status='aprovado') DESC, u.nome"
    lista = db().execute(q, a).fetchall()
    return pagina(T_BUSCA, lista=lista, f=f, servicos=SERVICOS, tipos=TIPOS)


@app.route("/cadastro/<papel>", methods=["GET", "POST"])
def cadastro(papel):
    if papel not in ("familia", "profissional"):
        abort(404)
    d = {}
    if request.method == "POST":
        d = {k: request.form.get(k, "").strip() for k in
             ("nome", "email", "telefone", "cidade", "tipo", "registro")}
        d["email"] = d["email"].lower()
        senha = request.form.get("senha", "")
        servicos = request.form.getlist("servicos")
        foto = request.files.get("foto")
        erro = None
        if len(senha) < 8:
            erro = "A senha precisa ter pelo menos 8 caracteres."
        elif papel == "profissional":
            if d["tipo"] not in TIPOS:
                erro = "Escolha a profissão."
            elif not servicos:
                erro = "Escolha ao menos um serviço."
            elif MED in servicos and d["tipo"] not in PODE_MEDICAR:
                erro = "Aplicação de medicações só pode ser oferecida por médicos, enfermeiros e técnicos de enfermagem."
            else:
                erro = erro_registro(d["tipo"], d["registro"])
            tem_foto = bool(foto and foto.filename)
            if not erro and CONSELHO.get(d["tipo"]) and not tem_foto:
                erro = "Envie a foto da sua carteira profissional (com foto)."
            if not erro and tem_foto and not request.form.get("consentimento"):
                erro = "Autorize o uso da foto para a verificação."
        if erro:
            flash(erro)
        else:
            try:
                nome_foto = salvar_foto(foto) if papel == "profissional" and foto and foto.filename else None
                c = db()
                cur = c.execute(
                    "INSERT INTO users(papel,nome,email,senha_hash,telefone,cidade) VALUES(?,?,?,?,?,?)",
                    (papel, d["nome"], d["email"], generate_password_hash(senha),
                     d["telefone"], d["cidade"]))
                uid = cur.lastrowid
                if papel == "profissional":
                    reg = (f"{CONSELHO[d['tipo']]} {d['registro'].upper()}"
                           if d["tipo"] in CONSELHO else "")
                    c.execute(
                        "INSERT INTO profissionais(user_id,tipo,registro,servicos,valor,sobre,foto,status)"
                        " VALUES(?,?,?,?,?,?,?,?)",
                        (uid, d["tipo"], reg, ",".join(servicos),
                         request.form.get("valor", "").strip(),
                         request.form.get("sobre", "").strip(), nome_foto,
                         "pendente" if nome_foto else "sem_foto"))
                else:
                    c.execute("INSERT INTO familias VALUES(?,?,?,?)",
                              (uid, request.form.get("paciente", ""),
                               ",".join(request.form.getlist("necessidades")),
                               request.form.get("obs", "")))
                c.commit()
                session["uid"] = uid
                return redirect(url_for("sucesso"))
            except sqlite3.IntegrityError:
                flash("Já existe uma conta com esse e-mail.")
            except ValueError as e:
                flash(str(e))
    return pagina(T_CADASTRO, papel=papel, d=d, servicos=SERVICOS, tipos=TIPOS)


@app.get("/sucesso")
@login_necessario
def sucesso():
    prof = usuario_atual()["papel"] == "profissional"
    return pagina(T_SUCESSO, prof=prof, destino=url_for("perfil" if prof else "busca"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and usuario_atual():
        return redirect(url_for("busca"))
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=?",
                         (request.form.get("email", "").strip().lower(),)).fetchone()
        if u and check_password_hash(u["senha_hash"], request.form.get("senha", "")):
            session["uid"] = u["id"]
            flash("Bem-vindo(a), " + u["nome"] + "!", "ok")
            return redirect(url_for("busca"))
        flash("E-mail ou senha incorretos.")
    return pagina(T_LOGIN)


@app.route("/esqueci", methods=["GET", "POST"])
def esqueci():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        u = db().execute("SELECT id,nome FROM users WHERE email=?", (email,)).fetchone()
        if u:
            token = secrets.token_urlsafe(32)
            validade = (datetime.now() + timedelta(minutes=30)).isoformat()
            db().execute("DELETE FROM reset_tokens WHERE user_id=?", (u["id"],))
            db().execute("INSERT INTO reset_tokens(token_hash,user_id,expira_em) VALUES(?,?,?)",
                         (hash_token(token), u["id"], validade))
            db().commit()
            link = url_for("redefinir", token=token, _external=True)
            enviar_email(email, "CuidarBem - redefinir senha",
                         f"Olá, {u['nome']}!\n\nClique no link para criar uma nova senha "
                         f"(vale por 30 minutos):\n{link}\n\nSe não foi você, ignore este e-mail.")
        # mesma resposta exista ou não o e-mail (não revela quem tem conta)
        flash("Se o e-mail estiver cadastrado, enviamos o link para redefinir a senha.", "ok")
        return redirect(url_for("login"))
    return pagina(T_ESQUECI)


@app.route("/redefinir/<token>", methods=["GET", "POST"])
def redefinir(token):
    r = db().execute("SELECT * FROM reset_tokens WHERE token_hash=?",
                     (hash_token(token),)).fetchone()
    if not r or datetime.fromisoformat(r["expira_em"]) < datetime.now():
        flash("Link inválido ou expirado. Peça um novo.")
        return redirect(url_for("esqueci"))
    if request.method == "POST":
        s1 = request.form.get("senha", "")
        s2 = request.form.get("senha2", "")
        if len(s1) < 8:
            flash("A senha precisa ter pelo menos 8 caracteres.")
        elif s1 != s2:
            flash("As senhas não são iguais.")
        else:
            db().execute("UPDATE users SET senha_hash=? WHERE id=?",
                         (generate_password_hash(s1), r["user_id"]))
            db().execute("DELETE FROM reset_tokens WHERE user_id=?", (r["user_id"],))
            db().commit()
            flash("Senha alterada com sucesso! Entre com a nova senha.", "ok")
            return redirect(url_for("login"))
    return pagina(T_REDEFINIR)


# ------------------------------------------------- app de celular (PWA / APK)
@app.get("/manifest.webmanifest")
def manifest():
    dados = {
        "name": "CuidarBem", "short_name": "CuidarBem",
        "description": "Encontre profissionais da saúde para cuidar de pessoas acamadas.",
        "lang": "pt-BR", "start_url": "/", "scope": "/", "display": "standalone",
        "background_color": "#d1fae5", "theme_color": "#16a34a",
        "icons": [
            {"src": "/icone-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
            {"src": "/icone-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
    }
    return Response(json.dumps(dados), mimetype="application/manifest+json")


@app.get("/icone-<int:tam>.png")
def icone(tam):
    if tam not in (192, 512):
        abort(404)
    img = base64.b64decode(ICONE_192 if tam == 192 else ICONE_512)
    return Response(img, mimetype="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/sw.js")
def service_worker():
    js = """self.addEventListener("install", e => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(clients.claim()));
self.addEventListener("fetch", e => {
  if (e.request.method !== "GET") return;
  e.respondWith(fetch(e.request).catch(() => new Response(
    "<meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>" +
    "<h2 style='font-family:sans-serif;padding:20px'>Sem conexão</h2>" +
    "<p style='font-family:sans-serif;padding:0 20px'>Conecte-se à internet para usar o CuidarBem.</p>",
    {headers: {"Content-Type": "text/html; charset=utf-8"}})));
});"""
    return Response(js, mimetype="application/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/.well-known/assetlinks.json")
def assetlinks():
    """Cole aqui o arquivo assetlinks.json gerado pelo PWABuilder (mesma pasta do app.py)."""
    try:
        with open("assetlinks.json", encoding="utf-8") as f:
            return Response(f.read(), mimetype="application/json")
    except FileNotFoundError:
        abort(404)


@app.get("/sair")
def sair():
    session.clear()
    return redirect(url_for("busca"))


@app.route("/perfil", methods=["GET", "POST"])
@login_necessario
def perfil():
    u = usuario_atual()
    p = db().execute("SELECT * FROM profissionais WHERE user_id=?", (u["id"],)).fetchone()
    if p and request.method == "POST" and p["status"] != "aprovado":
        foto = request.files.get("foto")
        if not request.form.get("consentimento"):
            flash("Autorize o uso da foto para a verificação.")
        else:
            try:
                nome = salvar_foto(foto)
                db().execute("UPDATE profissionais SET foto=?,status='pendente',motivo='' WHERE user_id=?",
                             (nome, u["id"]))
                db().commit()
                flash("Foto enviada. Sua verificação está em análise.", "ok")
                return redirect(url_for("perfil"))
            except ValueError as e:
                flash(str(e))
    return pagina(T_PERFIL, p=p)


@app.get("/admin")
@admin_necessario
def admin():
    lista = db().execute(
        "SELECT u.nome,p.* FROM profissionais p JOIN users u ON u.id=p.user_id "
        "WHERE p.foto IS NOT NULL ORDER BY (p.status='pendente') DESC, u.nome").fetchall()
    return pagina(T_ADMIN, lista=lista)


@app.get("/admin/foto/<int:uid>")
@admin_necessario
def foto(uid):
    p = db().execute("SELECT foto FROM profissionais WHERE user_id=?", (uid,)).fetchone()
    if not p or not p["foto"]:
        abort(404)
    return send_from_directory(UPLOADS, p["foto"])


@app.post("/admin/decidir/<int:uid>")
@admin_necessario
def decidir(uid):
    acao = request.form.get("acao")
    motivo = request.form.get("motivo", "").strip()
    if acao not in ("aprovado", "reprovado"):
        abort(400)
    if acao == "reprovado" and not motivo:
        flash("Escreva o motivo da recusa.")
        return redirect(url_for("admin"))
    db().execute("UPDATE profissionais SET status=?,motivo=? WHERE user_id=?",
                 (acao, motivo if acao == "reprovado" else "", uid))
    db().commit()
    return redirect(url_for("admin"))


init_db()  # cria o banco também quando roda em hospedagem (WSGI)

if __name__ == "__main__":
    app.run(debug=False)
