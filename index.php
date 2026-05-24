<?php
// Force UTF-8 and security headers
header('Content-Type: text/html; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Cache-Control: no-cache, no-store, must-revalidate');
header('Pragma: no-cache');

// Force HTTPS on Hostinger
if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] !== 'https') {
    header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'], true, 301);
    exit;
}

// Auto cache-busting based on file modification time
$cssV = filemtime(__DIR__ . '/css/styles.css') ?: time();
$jsV  = filemtime(__DIR__ . '/js/app.js') ?: time();
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=no, viewport-fit=cover">
    <meta name="description" content="Centro de Evaluación - Carnes Selectas Nayarit">
    <meta name="robots" content="noindex, nofollow">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <meta name="apple-mobile-web-app-title" content="CSN Eval">
    <meta name="theme-color" content="#E67E22">
    <meta name="mobile-web-app-capable" content="yes">
    <title>Centro de Evaluación · Carnes Selectas Nayarit</title>
    <link rel="icon" type="image/png" href="assets/logo.png">
    <link rel="apple-touch-icon" href="assets/icon-192.png">
    <link rel="manifest" href="manifest.json">
    <link rel="stylesheet" href="css/styles.css?v=<?= $cssV ?>">
    <style>
        /* PWA safe areas for notch/rounded corners */
        body { padding: env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left); }
        /* Prevent pull-to-refresh in PWA mode */
        html { overscroll-behavior: none; }
        /* Splash screen feel */
        @media (display-mode: standalone) {
            .shell { min-height: 100dvh; }
        }
    </style>
</head>
<body>
    <div class="shell">
        <div class="container" id="app">
            <div class="center-v" style="min-height:80vh">
                <div style="text-align:center;opacity:0.3">
                    <div style="font-size:32px;margin-bottom:12px">◌</div>
                    <div style="font-size:13px">Cargando...</div>
                </div>
            </div>
        </div>
    </div>
    <script src="js/app.js?v=<?= $jsV ?>"></script>
    <script>
    // Register PWA Service Worker
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('sw.js').then(function(reg) {
            console.log('SW registrado:', reg.scope);
        }).catch(function(err) {
            console.log('SW error:', err);
        });
    }
    </script>
</body>
</html>
