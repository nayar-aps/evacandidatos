<?php
require_once __DIR__ . '/config.php';

// Session config: 10 hours lifetime, persist across page reloads
ini_set('session.gc_maxlifetime', 36000);
ini_set('session.cookie_lifetime', 36000);
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', 1);
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', 1);
session_name(SESSION_NAME);
session_start();

// Security headers
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');

// Auto-logout after 10 minutes of inactivity
$inactivityLimit = 600; // 10 minutes in seconds
if (isset($_SESSION['admin_id']) && isset($_SESSION['_last_activity'])) {
    if (time() - $_SESSION['_last_activity'] > $inactivityLimit) {
        session_destroy();
        session_start();
    }
}
if (isset($_SESSION['admin_id'])) {
    $_SESSION['_last_activity'] = time();
}

$method = $_SERVER['REQUEST_METHOD'];
$action = $_GET['action'] ?? '';

$rateKey = 'rate_' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
if (!isset($_SESSION[$rateKey])) $_SESSION[$rateKey] = ['count' => 0, 'time' => time()];
if (time() - $_SESSION[$rateKey]['time'] > 60) $_SESSION[$rateKey] = ['count' => 0, 'time' => time()];
$_SESSION[$rateKey]['count']++;
if ($_SESSION[$rateKey]['count'] > 120) jsonResponse(['error' => 'Demasiadas solicitudes'], 429);

switch ($action) {

    case 'admin_login':
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $username = sanitize($input['username'] ?? '');
        $password = $input['password'] ?? '';
        if (empty($username) || empty($password)) jsonResponse(['error' => 'Usuario y contraseña requeridos'], 400);
        $db = getDB();
        $stmt = $db->prepare('SELECT id, username, full_name, role, password_hash FROM admins WHERE username = ? AND active = 1 LIMIT 1');
        $stmt->execute([$username]);
        $admin = $stmt->fetch();
        if (!$admin || !password_verify($password, $admin['password_hash'])) jsonResponse(['error' => 'Credenciales incorrectas'], 401);
        session_regenerate_id(true);
        session_regenerate_id(true);
        $_SESSION['admin_id'] = $admin['id'];
        $_SESSION['admin_logged'] = true;
        $_SESSION['admin_role'] = $admin['role'];
        $_SESSION['admin_name'] = $admin['full_name'];
        jsonResponse(['success' => true, 'username' => $admin['username'], 'full_name' => $admin['full_name'], 'role' => $admin['role']]);
        break;

    case 'admin_logout':
        session_destroy();
        jsonResponse(['success' => true]);
        break;

    case 'check_admin':
        jsonResponse(['logged' => !empty($_SESSION['admin_logged']), 'role' => $_SESSION['admin_role'] ?? '', 'full_name' => $_SESSION['admin_name'] ?? '']);
        break;

    case 'list_admins':
        requireAdmin(); requireRole('superadmin');
        $db = getDB();
        jsonResponse(['admins' => $db->query('SELECT id, username, full_name, role, active, created_at FROM admins ORDER BY created_at DESC')->fetchAll()]);
        break;

    case 'create_admin':
        requireAdmin(); requireRole('superadmin');
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $username = sanitize($input['username'] ?? '');
        $fullName = sanitize($input['full_name'] ?? '');
        $password = $input['password'] ?? '';
        $role = ($input['role'] ?? 'admin') === 'superadmin' ? 'superadmin' : 'admin';
        if (empty($username) || empty($fullName) || empty($password)) jsonResponse(['error' => 'Todos los campos son requeridos'], 400);
        if (strlen($password) < 4) jsonResponse(['error' => 'Contraseña: mínimo 4 caracteres'], 400);
        $db = getDB();
        $stmt = $db->prepare('SELECT COUNT(*) FROM admins WHERE username = ?');
        $stmt->execute([$username]);
        if ($stmt->fetchColumn() > 0) jsonResponse(['error' => 'El usuario ya existe'], 400);
        $stmt = $db->prepare('INSERT INTO admins (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)');
        $stmt->execute([$username, $fullName, password_hash($password, PASSWORD_DEFAULT), $role]);
        jsonResponse(['success' => true, 'admin' => ['id' => (int)$db->lastInsertId(), 'username' => $username, 'full_name' => $fullName, 'role' => $role, 'active' => 1]]);
        break;

    case 'toggle_admin':
        requireAdmin(); requireRole('superadmin');
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) jsonResponse(['error' => 'ID inválido'], 400);
        if ($id === ($_SESSION['admin_id'] ?? 0)) jsonResponse(['error' => 'No puedes desactivarte a ti mismo'], 400);
        $db = getDB();
        $db->prepare('UPDATE admins SET active = IF(active=1,0,1) WHERE id = ?')->execute([$id]);
        jsonResponse(['success' => true]);
        break;

    case 'delete_admin':
        requireAdmin(); requireRole('superadmin');
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $id = (int)($input['id'] ?? 0);
        if ($id <= 0) jsonResponse(['error' => 'ID inválido'], 400);
        if ($id === ($_SESSION['admin_id'] ?? 0)) jsonResponse(['error' => 'No puedes eliminarte a ti mismo'], 400);
        $db = getDB();
        $db->prepare('DELETE FROM admins WHERE id = ?')->execute([$id]);
        jsonResponse(['success' => true]);
        break;

    case 'update_admin':
        requireAdmin(); requireRole('superadmin');
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $id = (int)($input['id'] ?? 0);
        $fullName = sanitize($input['full_name'] ?? '');
        $username = sanitize($input['username'] ?? '');
        $role = ($input['role'] ?? 'admin') === 'superadmin' ? 'superadmin' : 'admin';
        if ($id <= 0 || empty($fullName) || empty($username)) jsonResponse(['error' => 'Datos incompletos'], 400);
        $db = getDB();
        $stmt = $db->prepare('SELECT COUNT(*) FROM admins WHERE username = ? AND id != ?');
        $stmt->execute([$username, $id]);
        if ((int)$stmt->fetchColumn() > 0) jsonResponse(['error' => 'El nombre de usuario ya existe'], 400);
        $db->prepare('UPDATE admins SET full_name = ?, username = ?, role = ? WHERE id = ?')->execute([$fullName, $username, $role, $id]);
        jsonResponse(['success' => true]);
        break;

    case 'send_email':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $email = sanitize($input['email'] ?? '');
        $name = sanitize($input['name'] ?? '');
        $position = sanitize($input['position'] ?? '');
        $key = sanitize($input['key'] ?? '');
        $link = sanitize($input['link'] ?? '');
        $instruments = $input['instruments'] ?? [];
        if (empty($email) || empty($name) || empty($key)) jsonResponse(['error' => 'Datos incompletos'], 400);
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) jsonResponse(['error' => 'Email inválido'], 400);
        // Build HTML email
        $instHtml = '';
        foreach ($instruments as $inst) {
            $instHtml .= '<tr><td style="padding:6px 12px;font-size:14px;border-bottom:1px solid #f0efed;">✓ ' . htmlspecialchars($inst) . '</td></tr>';
        }
        $html = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:0;font-family:Arial,Helvetica,sans-serif;background:#f4f3f1;">
        <table width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;margin:20px auto;background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08);">
        <tr><td style="background:linear-gradient(135deg,#E67E22,#D35400);padding:28px 32px;text-align:center;">
            <h1 style="margin:0;color:#fff;font-size:22px;">Carnes Selectas Nayarit</h1>
            <p style="margin:6px 0 0;color:#FFD4A8;font-size:13px;">Área de Recursos Humanos</p>
        </td></tr>
        <tr><td style="padding:28px 32px;">
            <p style="font-size:16px;color:#1a1a1a;margin:0 0 16px;">Hola <strong>' . htmlspecialchars($name) . '</strong>,</p>
            <p style="font-size:14px;color:#555;line-height:1.7;margin:0 0 20px;">Te informamos que se te han asignado evaluaciones para la posición de <strong>' . htmlspecialchars($position) . '</strong>. Por favor ingresa a la plataforma para completarlas.</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#FFF7ED;border-radius:10px;margin-bottom:20px;">
            <tr><td style="padding:18px 22px;">
                <table width="100%" cellpadding="0" cellspacing="0">
                <tr><td style="font-size:12px;color:#92400E;padding-bottom:8px;">🔗 ENLACE DE ACCESO</td></tr>
                <tr><td style="padding-bottom:12px;"><a href="' . htmlspecialchars($link) . '" style="color:#E67E22;font-size:15px;font-weight:bold;text-decoration:none;">' . htmlspecialchars($link) . '</a></td></tr>
                <tr><td style="font-size:12px;color:#92400E;padding-bottom:8px;">🔑 TU LLAVE DE ACCESO</td></tr>
                <tr><td><span style="display:inline-block;background:#E67E22;color:#fff;font-size:22px;font-weight:bold;letter-spacing:4px;padding:8px 20px;border-radius:8px;">' . htmlspecialchars($key) . '</span></td></tr>
                </table>
            </td></tr></table>
            <p style="font-size:13px;font-weight:bold;color:#1a1a1a;margin:0 0 8px;">📋 Evaluaciones asignadas:</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:#fafaf9;border-radius:8px;margin-bottom:20px;border:1px solid #e8e6e0;">' . $instHtml . '</table>
            <p style="font-size:13px;font-weight:bold;color:#1a1a1a;margin:0 0 8px;">Instrucciones:</p>
            <table cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
            <tr><td style="font-size:14px;color:#555;padding:4px 0;">1️⃣ Ingresa al enlace</td></tr>
            <tr><td style="font-size:14px;color:#555;padding:4px 0;">2️⃣ Escribe tu llave de acceso</td></tr>
            <tr><td style="font-size:14px;color:#555;padding:4px 0;">3️⃣ Completa cada evaluación</td></tr>
            </table>
            <p style="font-size:13px;color:#999;font-style:italic;margin:0;">No hay respuestas buenas ni malas. Tus respuestas son confidenciales.</p>
        </td></tr>
        <tr><td style="background:#f4f3f1;padding:16px 32px;text-align:center;border-top:1px solid #e8e6e0;">
            <p style="font-size:11px;color:#999;margin:0;">Carnes Selectas Nayarit · Área de Recursos Humanos</p>
            <p style="font-size:11px;color:#bbb;margin:4px 0 0;">Este es un correo automático, no responder a este mensaje.</p>
        </td></tr>
        <tr><td style="padding:20px 32px 28px;text-align:center;">
            <img src="https://rhcsn.xyz/evacandidatos/assets/logo.png" alt="Carnes Selectas Nayarit" width="90" height="90" style="display:inline-block;border-radius:50%;border:2px solid #e8e6e0;" />
        </td></tr></table></body></html>';
        // Send via SMTP
        $smtpHost = 'smtp.hostinger.com';
        $smtpPort = 465;
        $smtpUser = 'notificaciones@rhcsn.xyz';
        $smtpPass = 'M3d1n4.22';
        $fromName = 'CSN Recursos Humanos';
        $subject = 'Evaluaciones asignadas — ' . htmlspecialchars($position) . ' | CSN';
        // Use PHP mail with SMTP headers or fsockopen
        $errno = 0; $errstr = '';
        $smtp = @fsockopen('ssl://' . $smtpHost, $smtpPort, $errno, $errstr, 10);
        if (!$smtp) jsonResponse(['error' => 'No se pudo conectar al servidor de correo: ' . $errstr], 500);
        function smtpRead($smtp) { $r = ''; while ($line = fgets($smtp, 515)) { $r .= $line; if (substr($line, 3, 1) == ' ') break; } return $r; }
        function smtpCmd($smtp, $cmd) { fwrite($smtp, $cmd . "\r\n"); return smtpRead($smtp); }
        smtpRead($smtp); // greeting
        smtpCmd($smtp, 'EHLO rhcsn.xyz');
        smtpCmd($smtp, 'AUTH LOGIN');
        smtpCmd($smtp, base64_encode($smtpUser));
        $authResult = smtpCmd($smtp, base64_encode($smtpPass));
        if (strpos($authResult, '235') === false) { fclose($smtp); jsonResponse(['error' => 'Error de autenticación SMTP'], 500); }
        smtpCmd($smtp, 'MAIL FROM:<' . $smtpUser . '>');
        smtpCmd($smtp, 'RCPT TO:<' . $email . '>');
        smtpCmd($smtp, 'DATA');
        $boundary = md5(time());
        $headers = "From: {$fromName} <{$smtpUser}>\r\n"
            . "To: {$name} <{$email}>\r\n"
            . "Subject: {$subject}\r\n"
            . "MIME-Version: 1.0\r\n"
            . "Content-Type: text/html; charset=utf-8\r\n"
            . "X-Mailer: CSN-Evaluacion\r\n";
        $dataResult = smtpCmd($smtp, $headers . "\r\n" . $html . "\r\n.");
        smtpCmd($smtp, 'QUIT');
        fclose($smtp);
        if (strpos($dataResult, '250') === false) jsonResponse(['error' => 'Error al enviar correo'], 500);
        jsonResponse(['success' => true]);
        break;

    case 'change_password':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $newPass = $input['new_password'] ?? '';
        if (strlen($newPass) < 4) jsonResponse(['error' => 'Mínimo 4 caracteres'], 400);
        $db = getDB();
        $db->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([password_hash($newPass, PASSWORD_DEFAULT), $_SESSION['admin_id']]);
        jsonResponse(['success' => true]);
        break;

    case 'reset_password':
        requireAdmin();
        requireRole('superadmin');
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $targetId = (int)($input['id'] ?? 0);
        if ($targetId <= 0) jsonResponse(['error' => 'ID inválido'], 400);
        // Generate random password
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
        $newPass = '';
        for ($i = 0; $i < 8; $i++) $newPass .= $chars[random_int(0, strlen($chars) - 1)];
        $db = getDB();
        $db->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([password_hash($newPass, PASSWORD_DEFAULT), $targetId]);
        jsonResponse(['success' => true, 'new_password' => $newPass]);
        break;

    case 'create_candidate':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $name = sanitize($input['name'] ?? '');
        $position = sanitize($input['position'] ?? '');
        $department = sanitize($input['department'] ?? '');
        $recruiter = sanitize($input['recruiter'] ?? '');
        $applyDate = sanitize($input['apply_date'] ?? date('Y-m-d'));
        $email = sanitize($input['email'] ?? '');
        $instruments = $input['instruments'] ?? ['disc'];
        if (empty($name) || empty($position)) jsonResponse(['error' => 'Nombre y posición requeridos'], 400);
        if (empty($instruments)) jsonResponse(['error' => 'Selecciona al menos un instrumento'], 400);
        $db = getDB();
        $attempts = 0;
        do { $key = generateAccessKey(); $stmt = $db->prepare('SELECT COUNT(*) FROM candidates WHERE access_key = ?'); $stmt->execute([$key]); $exists = $stmt->fetchColumn() > 0; $attempts++; } while ($exists && $attempts < 10);
        try {
            $db->prepare('INSERT INTO candidates (name, position, department, recruiter, apply_date, phone, access_key, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')->execute([$name, $position, $department, $recruiter, $applyDate, $phone, $key, $_SESSION['admin_id'] ?? 0]);
        } catch (PDOException $e) {
            // Fallback if phone column doesn't exist yet
            $db->prepare('INSERT INTO candidates (name, position, department, recruiter, apply_date, access_key, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)')->execute([$name, $position, $department, $recruiter, $applyDate, $key, $_SESSION['admin_id'] ?? 0]);
        }
        $candId = (int)$db->lastInsertId();
        $stmtInst = $db->prepare('INSERT IGNORE INTO candidate_instruments (candidate_id, instrument_id) VALUES (?, ?)');
        foreach ($instruments as $inst) { $stmtInst->execute([$candId, sanitize($inst)]); }
        jsonResponse(['success' => true, 'candidate' => ['id' => $candId, 'name' => $name, 'position' => $position, 'department' => $department, 'recruiter' => $recruiter, 'apply_date' => $applyDate, 'email' => $email, 'key' => $key, 'status' => 'pending', 'instruments' => $instruments, 'created_at' => date('c')]]);
        break;

    case 'list_candidates':
        requireAdmin();
        $db = getDB();
        $candidates = $db->query('SELECT c.* FROM candidates c ORDER BY c.created_at DESC')->fetchAll();
        foreach ($candidates as &$cand) {
            $stmt = $db->prepare('SELECT ci.instrument_id, ci.status, r.score_d, r.score_i, r.score_s, r.score_c, r.primary_style, r.scores_json, r.completed_at, r.answers_json FROM candidate_instruments ci LEFT JOIN results r ON r.candidate_id = ci.candidate_id AND r.instrument_id = ci.instrument_id WHERE ci.candidate_id = ?');
            $stmt->execute([$cand['id']]);
            $cand['instruments'] = $stmt->fetchAll();
            $completedAll = true; $hasAny = false;
            foreach ($cand['instruments'] as $inst) { $hasAny = true; if ($inst['status'] !== 'completed') $completedAll = false; }
            $cand['all_completed'] = $hasAny && $completedAll;
        }
        unset($cand);
        jsonResponse(['candidates' => $candidates]);
        break;

    case 'update_candidate_instruments':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $id = (int)($input['id'] ?? 0);
        $instruments = $input['instruments'] ?? [];
        if ($id <= 0 || empty($instruments)) jsonResponse(['error' => 'Datos incompletos'], 400);
        $db = getDB();
        // Update candidate data if provided
        $candData = $input['candidate_data'] ?? null;
        if ($candData && !empty($candData['name'])) {
            try {
                $db->prepare('UPDATE candidates SET name = ?, position = ?, department = ?, recruiter = ?, email = ?, apply_date = ? WHERE id = ?')->execute([
                    sanitize($candData['name']), sanitize($candData['position'] ?? ''),
                    sanitize($candData['department'] ?? ''), sanitize($candData['recruiter'] ?? ''),
                    sanitize($candData['email'] ?? ''), sanitize($candData['apply_date'] ?? date('Y-m-d')), $id
                ]);
            } catch (PDOException $e) {
                $db->prepare('UPDATE candidates SET name = ?, position = ?, department = ?, recruiter = ?, apply_date = ? WHERE id = ?')->execute([
                    sanitize($candData['name']), sanitize($candData['position'] ?? ''),
                    sanitize($candData['department'] ?? ''), sanitize($candData['recruiter'] ?? ''),
                    sanitize($candData['apply_date'] ?? date('Y-m-d')), $id
                ]);
            }
        }
        // Get currently completed instruments (can't remove these)
        $stmt = $db->prepare('SELECT instrument_id FROM candidate_instruments WHERE candidate_id = ? AND status = "completed"');
        $stmt->execute([$id]);
        $completed = array_column($stmt->fetchAll(), 'instrument_id');
        foreach ($completed as $cInst) {
            if (!in_array($cInst, $instruments)) $instruments[] = $cInst;
        }
        $db->prepare('DELETE FROM candidate_instruments WHERE candidate_id = ? AND status = "pending" AND instrument_id NOT IN (' . implode(',', array_fill(0, count($instruments), '?')) . ')')->execute(array_merge([$id], $instruments));
        $stmtAdd = $db->prepare('INSERT IGNORE INTO candidate_instruments (candidate_id, instrument_id) VALUES (?, ?)');
        foreach ($instruments as $inst) { $stmtAdd->execute([$id, sanitize($inst)]); }
        $stmt2 = $db->prepare('SELECT COUNT(*) FROM candidate_instruments WHERE candidate_id = ? AND status = "pending"');
        $stmt2->execute([$id]);
        $pendingCount = (int)$stmt2->fetchColumn();
        $newStatus = $pendingCount > 0 ? 'pending' : 'completed';
        $db->prepare('UPDATE candidates SET status = ? WHERE id = ?')->execute([$newStatus, $id]);
        jsonResponse(['success' => true]);
        break;

    case 'delete_candidate':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $id = (int)((getInput())['id'] ?? 0);
        if ($id <= 0) jsonResponse(['error' => 'ID inválido'], 400);
        $db = getDB();
        $isSuperadmin = ($_SESSION['admin_role'] ?? '') === 'superadmin';
        $stmt = $db->prepare('SELECT COUNT(*) FROM results WHERE candidate_id = ?'); $stmt->execute([$id]);
        $hasResults = (int)$stmt->fetchColumn() > 0;
        if ($hasResults && !$isSuperadmin) jsonResponse(['error' => 'No se puede eliminar un candidato con evaluaciones completadas'], 400);
        $db->prepare('DELETE FROM results WHERE candidate_id = ?')->execute([$id]);
        $db->prepare('DELETE FROM candidate_instruments WHERE candidate_id = ?')->execute([$id]);
        $db->prepare('DELETE FROM candidates WHERE id = ?')->execute([$id]);
        jsonResponse(['success' => true]);
        break;

    case 'send_result_email':
        requireAdmin();
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $email = sanitize($input['email'] ?? '');
        $name = sanitize($input['name'] ?? '');
        $position = sanitize($input['position'] ?? '');
        $instrument = sanitize($input['instrument'] ?? '');
        $pdfBase64 = $input['pdf_base64'] ?? '';
        $fileName = sanitize($input['file_name'] ?? 'resultado.pdf');
        if (empty($email) || empty($name) || empty($pdfBase64)) jsonResponse(['error' => 'Datos incompletos'], 400);
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) jsonResponse(['error' => 'Email inválido'], 400);
        // Build HTML email
        $html = '<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:0;font-family:Arial,Helvetica,sans-serif;background:#f4f3f1;">
        <table width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;margin:20px auto;background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.08);">
        <tr><td style="background:linear-gradient(135deg,#E67E22,#D35400);padding:28px 32px;text-align:center;">
            <h1 style="margin:0;color:#fff;font-size:22px;">Carnes Selectas Nayarit</h1>
            <p style="margin:6px 0 0;color:#FFD4A8;font-size:13px;">Área de Recursos Humanos</p>
        </td></tr>
        <tr><td style="padding:28px 32px;">
            <p style="font-size:16px;color:#1a1a1a;margin:0 0 16px;">Resultados de evaluación</p>
            <p style="font-size:14px;color:#555;line-height:1.7;margin:0 0 20px;">Se adjunta el reporte de <strong>' . htmlspecialchars($instrument) . '</strong> correspondiente a <strong>' . htmlspecialchars($name) . '</strong> para la posición de <strong>' . htmlspecialchars($position) . '</strong>.</p>
            <p style="font-size:13px;color:#999;font-style:italic;">El documento PDF se encuentra adjunto a este correo.</p>
        </td></tr>
        <tr><td style="background:#f4f3f1;padding:16px 32px;text-align:center;border-top:1px solid #e8e6e0;">
            <p style="font-size:11px;color:#999;margin:0;">Carnes Selectas Nayarit · Área de Recursos Humanos</p>
        </td></tr>
        <tr><td style="padding:20px 32px 28px;text-align:center;">
            <img src="https://rhcsn.xyz/evacandidatos/assets/logo.png" alt="CSN" width="90" height="90" style="display:inline-block;border-radius:50%;border:2px solid #e8e6e0;" />
        </td></tr></table></body></html>';
        // Send via SMTP with attachment
        $smtpHost = 'smtp.hostinger.com';
        $smtpPort = 465;
        $smtpUser = 'notificaciones@rhcsn.xyz';
        $smtpPass = 'M3d1n4.22';
        $fromName = 'CSN Recursos Humanos';
        $subject = 'Resultados ' . $instrument . ' — ' . $name . ' | CSN';
        $boundary = md5(uniqid(time()));
        $pdfData = base64_decode($pdfBase64);
        $pdfB64Chunked = chunk_split(base64_encode($pdfData));
        // Build MIME message
        $mime = "From: {$fromName} <{$smtpUser}>\r\n"
            . "To: <{$email}>\r\n"
            . "Subject: {$subject}\r\n"
            . "MIME-Version: 1.0\r\n"
            . "Content-Type: multipart/mixed; boundary=\"{$boundary}\"\r\n"
            . "\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: text/html; charset=utf-8\r\n"
            . "Content-Transfer-Encoding: 7bit\r\n"
            . "\r\n"
            . $html . "\r\n"
            . "--{$boundary}\r\n"
            . "Content-Type: application/pdf; name=\"{$fileName}\"\r\n"
            . "Content-Disposition: attachment; filename=\"{$fileName}\"\r\n"
            . "Content-Transfer-Encoding: base64\r\n"
            . "\r\n"
            . $pdfB64Chunked
            . "--{$boundary}--\r\n";
        $errno = 0; $errstr = '';
        $smtp = @fsockopen('ssl://' . $smtpHost, $smtpPort, $errno, $errstr, 10);
        if (!$smtp) jsonResponse(['error' => 'No se pudo conectar al servidor de correo'], 500);
        function smtpRead2($s) { $r=''; while($l=fgets($s,515)){$r.=$l;if(substr($l,3,1)==' ')break;} return $r; }
        function smtpCmd2($s,$c) { fwrite($s,$c."\r\n"); return smtpRead2($s); }
        smtpRead2($smtp);
        smtpCmd2($smtp, 'EHLO rhcsn.xyz');
        smtpCmd2($smtp, 'AUTH LOGIN');
        smtpCmd2($smtp, base64_encode($smtpUser));
        $authRes = smtpCmd2($smtp, base64_encode($smtpPass));
        if (strpos($authRes,'235')===false) { fclose($smtp); jsonResponse(['error'=>'Error autenticación SMTP'],500); }
        smtpCmd2($smtp, 'MAIL FROM:<'.$smtpUser.'>');
        smtpCmd2($smtp, 'RCPT TO:<'.$email.'>');
        smtpCmd2($smtp, 'DATA');
        $dataRes = smtpCmd2($smtp, $mime . "\r\n.");
        smtpCmd2($smtp, 'QUIT');
        fclose($smtp);
        if (strpos($dataRes,'250')===false) jsonResponse(['error'=>'Error al enviar correo'],500);
        jsonResponse(['success' => true]);
        break;

    case 'get_result':
        requireAdmin();
        $id = (int)($_GET['candidate_id'] ?? 0);
        $instId = sanitize($_GET['instrument_id'] ?? 'disc');
        if ($id <= 0) jsonResponse(['error' => 'ID inválido'], 400);
        $db = getDB();
        $stmt = $db->prepare('SELECT c.*, r.score_d, r.score_i, r.score_s, r.score_c, r.primary_style, r.scores_json, r.completed_at, r.answers_json, r.instrument_id FROM candidates c JOIN results r ON c.id = r.candidate_id WHERE c.id = ? AND r.instrument_id = ?');
        $stmt->execute([$id, $instId]);
        $result = $stmt->fetch();
        if (!$result) jsonResponse(['error' => 'Resultado no encontrado'], 404);
        jsonResponse(['result' => $result]);
        break;

    case 'validate_key':
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $key = strtoupper(sanitize((getInput())['key'] ?? ''));
        if (strlen($key) !== 6) jsonResponse(['error' => 'Llave inválida'], 400);
        $db = getDB();
        $stmt = $db->prepare('SELECT id, name, position, department, recruiter, status FROM candidates WHERE access_key = ? LIMIT 1');
        $stmt->execute([$key]);
        $candidate = $stmt->fetch();
        if (!$candidate) jsonResponse(['error' => 'Llave no encontrada'], 404);
        // Get instruments
        $stmt2 = $db->prepare('SELECT instrument_id, status FROM candidate_instruments WHERE candidate_id = ? ORDER BY id');
        $stmt2->execute([$candidate['id']]);
        $instruments = $stmt2->fetchAll();
        $pendingCount = 0;
        foreach ($instruments as $inst) { if ($inst['status'] === 'pending') $pendingCount++; }
        if ($pendingCount === 0 && count($instruments) > 0) jsonResponse(['error' => 'Todas las evaluaciones ya fueron completadas'], 400);
        $token = bin2hex(random_bytes(32));
        $_SESSION['candidate_token'] = $token;
        $_SESSION['candidate_id'] = $candidate['id'];
        $candidate['instruments'] = $instruments;
        jsonResponse(['success' => true, 'candidate' => $candidate, 'token' => $token]);
        break;

    case 'submit_result':
        if ($method !== 'POST') jsonResponse(['error' => 'Método no permitido'], 405);
        $input = getInput();
        $token = $input['token'] ?? '';
        if (empty($token) || $token !== ($_SESSION['candidate_token'] ?? '')) jsonResponse(['error' => 'Token inválido'], 403);
        $candidateId = $_SESSION['candidate_id'] ?? 0;
        $instrumentId = sanitize($input['instrument_id'] ?? 'disc');
        if (empty($candidateId)) jsonResponse(['error' => 'Datos incompletos'], 400);
        session_write_close(); // Release session lock for the DB operations
        $db = getDB();
        $stmt = $db->prepare('SELECT COUNT(*) FROM results WHERE candidate_id = ? AND instrument_id = ?'); $stmt->execute([$candidateId, $instrumentId]);
        if ($stmt->fetchColumn() > 0) jsonResponse(['error' => 'Resultado ya registrado'], 400);
        $scores = $input['scores'] ?? [];
        $scoresJson = isset($input['scores_json']) ? json_encode($input['scores_json']) : null;
        $d = (int)($scores['D'] ?? 0); $i = (int)($scores['I'] ?? 0); $s = (int)($scores['S'] ?? 0); $c = (int)($scores['C'] ?? 0);
        $primary = ($instrumentId === 'disc') ? array_keys(['D'=>$d,'I'=>$i,'S'=>$s,'C'=>$c], max([$d,$i,$s,$c]))[0] : '';
        $db->prepare('INSERT INTO results (candidate_id, instrument_id, score_d, score_i, score_s, score_c, primary_style, scores_json, answers_json) VALUES (?,?,?,?,?,?,?,?,?)')->execute([$candidateId, $instrumentId, $d, $i, $s, $c, $primary, $scoresJson, json_encode($input['answers'] ?? [])]);
        $db->prepare('UPDATE candidate_instruments SET status="completed" WHERE candidate_id=? AND instrument_id=?')->execute([$candidateId, $instrumentId]);
        // Check if all instruments are completed
        $stmt = $db->prepare('SELECT COUNT(*) FROM candidate_instruments WHERE candidate_id = ? AND status = "pending"');
        $stmt->execute([$candidateId]);
        if ((int)$stmt->fetchColumn() === 0) {
            $db->prepare('UPDATE candidates SET status="completed" WHERE id=?')->execute([$candidateId]);
        }
        jsonResponse(['success' => true, 'primary' => $primary]);
        break;

    default:
        jsonResponse(['error' => 'Acción no encontrada'], 404);
}

function requireAdmin() { if (empty($_SESSION['admin_logged'])) jsonResponse(['error' => 'No autorizado'], 401); }
function requireRole($role) { if (($_SESSION['admin_role'] ?? '') !== $role) jsonResponse(['error' => 'Permisos insuficientes'], 403); }
