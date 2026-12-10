# 🩺 CuidarBem

Aplicativo web (Flask) para **buscar profissionais da saúde** para o cuidado de pessoas acamadas: higiene pessoal, troca de fraldas, curativos, aplicação de medicações e mais.

Funciona no navegador e pode ser instalado no celular como app (PWA / APK).

## Recursos

- **Dois cadastros:** família/paciente e profissional da saúde
- **Login** com senha criptografada e **redefinição de senha** por e-mail
- **Busca** por serviço, cidade e tipo de profissional (somente para quem fez login)
- **Validação do registro profissional** (CRM, COREN, CREFITO) no formato número/UF
- **Verificação de identidade:** foto da carteira profissional, aprovada ou recusada (com motivo) por um administrador
- Aplicação de medicações só para médicos, enfermeiros e técnicos de enfermagem
- Instalável no celular (manifesto, ícone e service worker)

## Como rodar no seu computador

```bash
pip install -r requirements.txt
python app.py
```

Abra http://127.0.0.1:5000

## Variáveis de ambiente

| Variável | Para que serve |
|---|---|
| `SECRET_KEY` | Chave secreta das sessões de login (use uma frase longa e aleatória) |
| `ADMIN_EMAIL` | E-mail de quem acessa a aba **Revisão** e aprova as carteiras |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | Envio do e-mail de redefinição de senha (opcional; sem isso, o link aparece no terminal) |

## Hospedagem

O app roda em hospedagens Python como o PythonAnywhere (arquivo WSGI com `from app import app as application`).
Para virar APK, use o [PWABuilder](https://www.pwabuilder.com) com o endereço do site (https) e salve o `assetlinks.json` gerado ao lado do `app.py`.

## Segurança e privacidade

- O banco (`cuidarbem.db`) e as fotos (`uploads_privados/`) **não** vão para o repositório (veja `.gitignore`).
- O app trata dados pessoais e fotos de documentos, que são dados sensíveis pela **LGPD**. Antes de abrir ao público, tenha política de privacidade, HTTPS, proteção CSRF e limite de tentativas de login.
- A validação do registro profissional confere apenas o **formato**; não consulta o conselho.

## Próximos passos

- Consulta real do registro em API de conselhos profissionais
- Reconhecimento facial com serviço de verificação de identidade
- Solicitação de atendimento, agendamento e avaliações
- Proteção CSRF e limite de tentativas de login
