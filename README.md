# CSN Centro de Evaluación Psicométrica

Plataforma de evaluación psicométrica para Carnes Selectas Nayarit — Progressive Web App (PWA).

## 📱 Instalación como App

### Android
1. Abre `https://rhcsn.xyz/evacandidatos/` en Chrome
2. Toca el menú ⋮ → **"Instalar app"** o **"Agregar a pantalla de inicio"**
3. La app aparecerá en tu launcher como cualquier otra app

### iPhone / iPad
1. Abre `https://rhcsn.xyz/evacandidatos/` en Safari
2. Toca el botón **Compartir** (□↑)
3. Selecciona **"Agregar a pantalla de inicio"**
4. Toca **"Agregar"**

## 🧪 12 Instrumentos Psicométricos

| Instrumento | Preguntas | Tipo |
|---|---|---|
| 🎯 DISC | 26 | Ranking drag-and-drop |
| 👔 Liderazgo MLQ | 45 | Likert 0-4 |
| 🛡️ Integridad | 48 | Likert + Situacional |
| 💼 Ventas IPV-Chally | 30 | Likert + Situacional |
| 🧠 Cognitivo Factor G | 24 | Correcto/Incorrecto |
| 🏢 Assessment Center | 10 | Escenarios situacionales |
| 📜 NOM-035 Guía I | 17 | Sí/No |
| 📜 NOM-035 Guía II | 46 | Likert |
| 📜 NOM-035 Guía III | 81 | Likert |
| 🏢 GPTW Trust Index | 32 | Likert 1-7 |
| 📊 Gallup Q12 | 12 | Likert 1-5 |
| 🔄 Evaluación 360° | 24 | Likert 1-5 |

## 🛠️ Stack

- **Frontend:** Vanilla JS (SPA), CSS3, jsPDF
- **Backend:** PHP 8.3, PDO/MySQL
- **Hosting:** Hostinger Shared
- **Email:** SMTP Hostinger
- **PWA:** Service Worker + Web App Manifest

## 📂 Estructura

```
evacandidatos/
├── index.php          # Entry point + PWA meta tags
├── manifest.json      # PWA manifest
├── sw.js              # Service Worker
├── .htaccess          # Apache config
├── api/
│   ├── index.php      # API routes
│   └── config.php     # DB config + migrations
├── assets/
│   ├── logo.png       # Logo
│   ├── icon-192.png   # PWA icon
│   └── icon-512.png   # PWA icon large
├── css/
│   └── styles.css     # Styles
└── js/
    ├── app.js         # App (obfuscated)
    └── jspdf.min.js   # PDF library
```

## 🔐 Seguridad

- bcrypt password hashing
- Session regeneration on login
- HttpOnly + Secure + SameSite cookies
- X-Frame-Options, X-Content-Type-Options headers
- XSS escaping (esc() function)
- Input sanitization (server-side)
- Rate limiting on login
- 10min inactivity auto-logout
