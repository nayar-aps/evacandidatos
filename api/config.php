<?php
// ============================================
// Configuración de la aplicación DISC
// Carnes Selectas Nayarit
// ============================================
date_default_timezone_set('America/Mexico_City');

define('DB_HOST', 'localhost');
define('DB_NAME', 'u269546294_psicometria');
define('DB_USER', 'u269546294_adminpsico');
define('DB_PASS', 'M3d1n4.22');
define('DB_VERSION', 7); // Incrementar en cada cambio de esquema

define('API_SECRET', 'CSN_DISC_2024_' . md5(__FILE__));
define('SESSION_NAME', 'disc_admin_session');

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');

function getDB() {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $pdo = new PDO(
                'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4',
                DB_USER, DB_PASS,
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]
            );
            $pdo->exec("SET time_zone = '-06:00'");
            // Only check migrations once per session
            if (empty($_SESSION['_migrated_v' . DB_VERSION])) {
                autoMigrate($pdo);
                $_SESSION['_migrated_v' . DB_VERSION] = true;
            }
        } catch (PDOException $e) {
            http_response_code(500);
            echo json_encode(['error' => 'Error de conexión a la base de datos']);
            exit;
        }
    }
    return $pdo;
}

// ── AUTO MIGRACIÓN (NO DESTRUCTIVA) ──
function autoMigrate($pdo) {
    // Crear tabla de versiones si no existe
    $pdo->exec("CREATE TABLE IF NOT EXISTS _migrations (
        id INT AUTO_INCREMENT PRIMARY KEY,
        version INT NOT NULL,
        applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $stmt = $pdo->query("SELECT COALESCE(MAX(version), 0) FROM _migrations");
    $currentVersion = (int)$stmt->fetchColumn();

    if ($currentVersion >= DB_VERSION) return;

    // Helper: verificar si una tabla existe
    $tableExists = function($table) use ($pdo) {
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?");
        $stmt->execute([DB_NAME, $table]);
        return (int)$stmt->fetchColumn() > 0;
    };

    // Helper: verificar si una columna existe
    $columnExists = function($table, $column) use ($pdo) {
        try {
            $cols = $pdo->query("SHOW COLUMNS FROM `$table` LIKE '$column'")->fetchAll();
            return count($cols) > 0;
        } catch (PDOException $e) { return false; }
    };

    // ── Migración 1: Crear tablas SI NO EXISTEN ──
    if ($currentVersion < 1) {

        // Crear admins solo si no existe
        if (!$tableExists('admins')) {
            $pdo->exec("CREATE TABLE admins (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(50) NOT NULL UNIQUE,
                full_name VARCHAR(150) NOT NULL DEFAULT '',
                password_hash VARCHAR(255) NOT NULL,
                role ENUM('admin', 'superadmin') DEFAULT 'admin',
                active TINYINT(1) DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

            $hash = password_hash('admin123', PASSWORD_DEFAULT);
            $pdo->prepare("INSERT INTO admins (username, full_name, password_hash, role) VALUES ('admin', 'Administrador', ?, 'superadmin')")->execute([$hash]);
        }

        // Crear candidates solo si no existe
        if (!$tableExists('candidates')) {
            $pdo->exec("CREATE TABLE candidates (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(150) NOT NULL,
                position VARCHAR(150) NOT NULL,
                department VARCHAR(150) NOT NULL DEFAULT '',
                recruiter VARCHAR(150) NOT NULL DEFAULT '',
                apply_date DATE DEFAULT NULL,
                email VARCHAR(120) NOT NULL DEFAULT '',
                access_key VARCHAR(10) NOT NULL UNIQUE,
                status ENUM('pending', 'completed') DEFAULT 'pending',
                created_by INT DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_access_key (access_key)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }

        // Crear results solo si no existe
        if (!$tableExists('results')) {
            $pdo->exec("CREATE TABLE results (
                id INT AUTO_INCREMENT PRIMARY KEY,
                candidate_id INT NOT NULL,
                score_d INT NOT NULL DEFAULT 0,
                score_i INT NOT NULL DEFAULT 0,
                score_s INT NOT NULL DEFAULT 0,
                score_c INT NOT NULL DEFAULT 0,
                primary_style CHAR(1) NOT NULL,
                answers_json TEXT,
                completed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE,
                INDEX idx_candidate (candidate_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }

        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([1]);
    }

    // ── Migración 2: Agregar columnas faltantes (seguro para tablas existentes) ──
    if ($currentVersion < 2) {

        // Agregar columnas a candidates si faltan
        if ($tableExists('candidates') && !$columnExists('candidates', 'created_by')) {
            try { $pdo->exec("ALTER TABLE candidates ADD COLUMN created_by INT DEFAULT 0 AFTER status"); } catch (PDOException $e) {}
        }

        // Agregar columnas a admins si faltan
        if ($tableExists('admins')) {
            if (!$columnExists('admins', 'full_name')) {
                try { $pdo->exec("ALTER TABLE admins ADD COLUMN full_name VARCHAR(150) NOT NULL DEFAULT '' AFTER username"); } catch (PDOException $e) {}
            }
            if (!$columnExists('admins', 'role')) {
                try { $pdo->exec("ALTER TABLE admins ADD COLUMN role ENUM('admin','superadmin') DEFAULT 'admin' AFTER password_hash"); } catch (PDOException $e) {}
            }
            if (!$columnExists('admins', 'active')) {
                try { $pdo->exec("ALTER TABLE admins ADD COLUMN active TINYINT(1) DEFAULT 1 AFTER role"); } catch (PDOException $e) {}
            }

            // Si tiene pin_hash viejo, renombrar a password_hash
            if ($columnExists('admins', 'pin_hash')) {
                try {
                    $pdo->exec("ALTER TABLE admins CHANGE COLUMN pin_hash password_hash VARCHAR(255) NOT NULL");
                    $hash = password_hash('admin123', PASSWORD_DEFAULT);
                    $pdo->prepare("UPDATE admins SET password_hash = ?, full_name = COALESCE(NULLIF(full_name,''), 'Administrador'), role = 'superadmin' WHERE username = 'admin'")->execute([$hash]);
                } catch (PDOException $e) {}
            }

            // Asegurar que exista al menos un superadmin
            $stmt = $pdo->query("SELECT COUNT(*) FROM admins WHERE role = 'superadmin' AND active = 1");
            if ((int)$stmt->fetchColumn() === 0) {
                // Promover el primer admin existente a superadmin
                $first = $pdo->query("SELECT id FROM admins ORDER BY id ASC LIMIT 1")->fetch();
                if ($first) {
                    $pdo->prepare("UPDATE admins SET role = 'superadmin', active = 1 WHERE id = ?")->execute([$first['id']]);
                } else {
                    // No hay admins, crear uno
                    $hash = password_hash('admin123', PASSWORD_DEFAULT);
                    $pdo->prepare("INSERT INTO admins (username, full_name, password_hash, role, active) VALUES ('admin', 'Administrador', ?, 'superadmin', 1)")->execute([$hash]);
                }
            }
        }

        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([2]);
    }

    // Futuras migraciones: if ($currentVersion < 3) { ... }

    // ── Migración 3: Campos adicionales en candidates ──
    if ($currentVersion < 3) {
        if ($tableExists('candidates')) {
            if (!$columnExists('candidates', 'department')) {
                try { $pdo->exec("ALTER TABLE candidates ADD COLUMN department VARCHAR(150) NOT NULL DEFAULT '' AFTER position"); } catch (PDOException $e) {}
            }
            if (!$columnExists('candidates', 'recruiter')) {
                try { $pdo->exec("ALTER TABLE candidates ADD COLUMN recruiter VARCHAR(150) NOT NULL DEFAULT '' AFTER department"); } catch (PDOException $e) {}
            }
        }
        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([3]);
    }

    // ── Migración 4: Soporte multi-instrumento ──
    if ($currentVersion < 4) {
        if (!$tableExists('candidate_instruments')) {
            $pdo->exec("CREATE TABLE candidate_instruments (
                id INT AUTO_INCREMENT PRIMARY KEY,
                candidate_id INT NOT NULL,
                instrument_id VARCHAR(30) NOT NULL,
                status ENUM('pending','completed') DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_cand_inst (candidate_id, instrument_id),
                INDEX idx_candidate (candidate_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
        if ($tableExists('results') && !$columnExists('results', 'instrument_id')) {
            try { $pdo->exec("ALTER TABLE results ADD COLUMN instrument_id VARCHAR(30) NOT NULL DEFAULT 'disc' AFTER candidate_id"); } catch (PDOException $e) {}
        }
        // Migrar candidatos existentes
        if ($tableExists('candidate_instruments') && $tableExists('candidates')) {
            try {
                $pdo->exec("INSERT IGNORE INTO candidate_instruments (candidate_id, instrument_id, status) SELECT candidate_id, 'disc', 'completed' FROM results WHERE instrument_id = 'disc'");
                $pdo->exec("INSERT IGNORE INTO candidate_instruments (candidate_id, instrument_id, status) SELECT id, 'disc', status FROM candidates c WHERE NOT EXISTS (SELECT 1 FROM candidate_instruments ci WHERE ci.candidate_id = c.id)");
            } catch (PDOException $e) {}
        }
        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([4]);
    }

    // ── Migración 5: Campo scores_json para instrumentos genéricos ──
    if ($currentVersion < 5) {
        if ($tableExists('results') && !$columnExists('results', 'scores_json')) {
            try { $pdo->exec("ALTER TABLE results ADD COLUMN scores_json TEXT AFTER primary_style"); } catch (PDOException $e) {}
        }
        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([5]);
    }

    // ── Migración 6: Campo fecha de aplicación ──
    if ($currentVersion < 6) {
        if ($tableExists('candidates') && !$columnExists('candidates', 'apply_date')) {
            try { $pdo->exec("ALTER TABLE candidates ADD COLUMN apply_date DATE DEFAULT NULL AFTER recruiter"); } catch (PDOException $e) {}
        }
        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([6]);
    }

    // ── Migración 7: Campo email del candidato ──
    if ($currentVersion < 7) {
        if ($tableExists('candidates') && !$columnExists('candidates', 'email')) {
            try { $pdo->exec("ALTER TABLE candidates ADD COLUMN email VARCHAR(120) NOT NULL DEFAULT '' AFTER apply_date"); } catch (PDOException $e) {}
        }
        $pdo->prepare("INSERT INTO _migrations (version) VALUES (?)")->execute([7]);
    }
}

function jsonResponse($data, $code = 200) {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function getInput() {
    return json_decode(file_get_contents('php://input'), true) ?? [];
}

function sanitize($str) {
    return htmlspecialchars(strip_tags(trim($str)), ENT_QUOTES, 'UTF-8');
}

function generateAccessKey() {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $key = '';
    for ($i = 0; $i < 6; $i++) $key .= $chars[random_int(0, strlen($chars) - 1)];
    return $key;
}
