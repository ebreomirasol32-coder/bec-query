<?php
// ============================================================
// BEC Smart Queue System - Client Gate (Authentication)
// ============================================================

session_start();

// Database connection
function getDB() {
    static $pdo = null;
    if ($pdo === null) {
        try {
            $pdo = new PDO("mysql:host=localhost;dbname=bec_queue_system;charset=utf8mb4",
                "root", "",
                [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                 PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
        } catch (PDOException $e) {
            die("Database connection failed");
        }
    }
    return $pdo;
}

$error = '';
$success = '';

// Handle logout
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: client-gate.php');
    exit;
}

// Handle registration
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'register') {
    $reg_employee_id = trim($_POST['reg_employee_id'] ?? '');
    $reg_full_name = trim($_POST['reg_full_name'] ?? '');
    $reg_email = trim($_POST['reg_email'] ?? '');
    $reg_password = $_POST['reg_password'] ?? '';
    $reg_confirm = $_POST['reg_confirm'] ?? '';
    
    if (empty($reg_employee_id) || empty($reg_full_name) || empty($reg_email) || empty($reg_password)) {
        $error = 'Please fill in all fields';
    } elseif ($reg_password !== $reg_confirm) {
        $error = 'Passwords do not match';
    } elseif (strlen($reg_password) < 6) {
        $error = 'Password must be at least 6 characters';
    } else {
        try {
            $pdo = getDB();
            
            // Check if employee_id already exists
            $stmt = $pdo->prepare("SELECT id FROM users WHERE employee_id = ?");
            $stmt->execute([$reg_employee_id]);
            if ($stmt->fetch()) {
                $error = 'Access ID already exists';
            } else {
                // Check if email already exists
                $stmt = $pdo->prepare("SELECT id FROM users WHERE email = ?");
                $stmt->execute([$reg_email]);
                if ($stmt->fetch()) {
                    $error = 'Email already exists';
                } else {
                    // Insert new user as viewer role (matches schema)
                    $password_hash = password_hash($reg_password, PASSWORD_DEFAULT);
                    $stmt = $pdo->prepare("INSERT INTO users (employee_id, full_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, 'viewer', 1)");
                    $stmt->execute([$reg_employee_id, $reg_full_name, $reg_email, $password_hash]);
                    $success = 'Registration successful! You can now login.';
                }
            }
        } catch (PDOException $e) {
            $error = 'Registration failed. Please try again.';
        }
    }
}

// Handle login
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    
    if (empty($username) || empty($password)) {
        $error = 'Please enter both access ID and password';
    } else {
        try {
            $pdo = getDB();
            // Check for client/viewer role by access ID or email
            $stmt = $pdo->prepare("SELECT id, employee_id, full_name, email, password_hash, role FROM users WHERE (employee_id = ? OR email = ?) AND role IN ('client','viewer') AND is_active = 1");
            $stmt->execute([$username, $username]);
            $user = $stmt->fetch();
            
            if ($user && password_verify($password, $user['password_hash'])) {
                // Update last login
                $updateStmt = $pdo->prepare("UPDATE users SET last_login = NOW() WHERE id = ?");
                $updateStmt->execute([$user['id']]);
                
                // Set session
                $_SESSION['client_logged_in'] = true;
                $_SESSION['client_user_id'] = $user['id'];
                $_SESSION['client_employee_id'] = $user['employee_id'];
                $_SESSION['client_full_name'] = $user['full_name'];
                $_SESSION['client_role'] = $user['role'];
                $_SESSION['client_login_time'] = time();
                
                header('Location: index.html?view=client');
                exit;
            } else if (!$user) {
                $error = 'Account not found or inactive';
            } else {
                $error = 'Invalid password';
            }
        } catch (PDOException $e) {
            $error = 'Database error. Please try again.';
        }
    }
}

// Check if already logged in
if (isset($_SESSION['client_logged_in']) && $_SESSION['client_logged_in'] === true) {
    header('Location: index.html?view=client');
    exit;
}

// Force login form after logout (logout param present)
if (isset($_GET['logout'])) {
    $show_register = false;
    $error = '';
} else {
    $show_register = isset($_GET['register']) || $error;
}
?>
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate" />
    <title><?php echo $show_register ? 'Register' : 'Login'; ?> - BEC Smart Queue Client</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet" />
    <link rel="stylesheet" href="Login Page/style.css" />
    <style>
      .auth-switch {
        margin-top: 16px;
        text-align: center;
        color: var(--text-muted);
        font-size: 0.9rem;
      }
      .auth-switch a {
        color: #79ddff;
        font-weight: 600;
        text-decoration: none;
        cursor: pointer;
      }
      .auth-switch a:hover {
        color: #ffffff;
      }
      .success-message {
        min-height: 20px;
        margin-bottom: 6px;
        color: #6ff2ba;
        font-size: 0.9rem;
        opacity: 0;
        transform: translateY(-2px);
        transition: opacity 0.25s ease, transform 0.25s ease;
      }
      .success-message.show {
        opacity: 1;
        transform: translateY(0);
      }
      .form-hidden {
        display: none !important;
      }
    </style>
  </head>
  <body>
    <div class="bg-orb orb-one" aria-hidden="true"></div>
    <div class="bg-orb orb-two" aria-hidden="true"></div>
    <div class="bg-orb orb-three" aria-hidden="true"></div>

    <main class="page">
      <section class="login-card" aria-label="<?php echo $show_register ? 'Registration' : 'Login'; ?> form card">
        <div class="brand-chip fade-up">BEC Smart Queue - Client Viewer</div>

        <div class="login-header fade-up">
          <h1><?php echo $show_register ? 'Create Account' : 'Welcome back'; ?></h1>
          <p><?php echo $show_register ? 'Register to view queue status and track your ticket.' : 'Sign in to view queue status and track your ticket.'; ?></p>
        </div>

        <?php if ($error): ?>
          <div class="error-message show"><?php echo htmlspecialchars($error); ?></div>
        <?php elseif ($success): ?>
          <div class="success-message show"><?php echo htmlspecialchars($success); ?></div>
        <?php else: ?>
          <div class="error-message"></div>
        <?php endif; ?>

        <!-- Login Form -->
        <form id="loginForm" class="login-form fade-up <?php echo $show_register ? 'form-hidden' : ''; ?>" method="POST" action="">
          <input type="hidden" name="action" value="login">
          
          <div class="input-group">
            <input
              id="username"
              name="username"
              type="text"
              autocomplete="username"
              placeholder=" "
              required
              value="<?php echo isset($_POST['action']) && $_POST['action'] === 'login' && isset($_POST['username']) ? htmlspecialchars($_POST['username']) : ''; ?>"
            />
            <label for="username">Access ID</label>
          </div>

          <div class="input-group">
            <input
              id="password"
              name="password"
              type="password"
              autocomplete="current-password"
              placeholder=" "
              required
            />
            <label for="password">Password</label>
            <button
              type="button"
              class="toggle-password"
              data-target="password"
              aria-label="Show password"
            >
              <svg class="eye-open" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 5c-6.2 0-10 7-10 7s3.8 7 10 7 10-7 10-7-3.8-7-10-7zm0 11a4 4 0 1 1 0-8 4 4 0 0 1 0 8z" />
              </svg>
              <svg class="eye-closed hidden" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M3.3 2 2 3.3l3 3A16.7 16.7 0 0 0 2 12s3.8 7 10 7c2.1 0 3.9-.7 5.4-1.6l3.3 3.3 1.3-1.3L3.3 2zM12 16a4 4 0 0 1-4-4c0-.7.2-1.3.5-1.8l5.3 5.3c-.5.3-1.1.5-1.8.5zm8.9-2.6A17.4 17.4 0 0 0 22 12s-3.8-7-10-7c-1.4 0-2.6.3-3.8.8l1.6 1.6A4 4 0 0 1 16.6 14l4.3 4.4z" />
              </svg>
            </button>
          </div>

          <div class="form-row">
            <label class="checkbox-wrap">
              <input type="checkbox" id="remember" name="remember" />
              <span>Remember me</span>
            </label>
            <a href="#" class="forgot-link">Forgot password?</a>
          </div>

          <button type="submit" class="login-button">
            <span class="btn-text">Login</span>
            <span class="spinner"></span>
          </button>

          <p class="auth-switch">New here? <a href="?register=1">Create an account</a></p>
        </form>

        <!-- Register Form -->
        <form id="registerForm" class="login-form fade-up <?php echo $show_register ? '' : 'form-hidden'; ?>" method="POST" action="">
          <input type="hidden" name="action" value="register">
          
          <div class="input-group">
            <input
              id="reg_employee_id"
              name="reg_employee_id"
              type="text"
              autocomplete="username"
              placeholder=" "
              required
              value="<?php echo isset($_POST['action']) && $_POST['action'] === 'register' && isset($_POST['reg_employee_id']) ? htmlspecialchars($_POST['reg_employee_id']) : ''; ?>"
            />
            <label for="reg_employee_id">Access ID</label>
          </div>

          <div class="input-group">
            <input
              id="reg_full_name"
              name="reg_full_name"
              type="text"
              autocomplete="name"
              placeholder=" "
              required
              value="<?php echo isset($_POST['action']) && $_POST['action'] === 'register' && isset($_POST['reg_full_name']) ? htmlspecialchars($_POST['reg_full_name']) : ''; ?>"
            />
            <label for="reg_full_name">Full Name</label>
          </div>

          <div class="input-group">
            <input
              id="reg_email"
              name="reg_email"
              type="email"
              autocomplete="email"
              placeholder=" "
              required
              value="<?php echo isset($_POST['action']) && $_POST['action'] === 'register' && isset($_POST['reg_email']) ? htmlspecialchars($_POST['reg_email']) : ''; ?>"
            />
            <label for="reg_email">Email address</label>
          </div>

          <div class="input-group">
            <input
              id="reg_password"
              name="reg_password"
              type="password"
              autocomplete="new-password"
              placeholder=" "
              required
            />
            <label for="reg_password">Password</label>
            <button
              type="button"
              class="toggle-password"
              data-target="reg_password"
              aria-label="Show password"
            >
              <svg class="eye-open" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 5c-6.2 0-10 7-10 7s3.8 7 10 7 10-7 10-7-3.8-7-10-7zm0 11a4 4 0 1 1 0-8 4 4 0 0 1 0 8z" />
              </svg>
              <svg class="eye-closed hidden" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M3.3 2 2 3.3l3 3A16.7 16.7 0 0 0 2 12s3.8 7 10 7c2.1 0 3.9-.7 5.4-1.6l3.3 3.3 1.3-1.3L3.3 2zM12 16a4 4 0 0 1-4-4c0-.7.2-1.3.5-1.8l5.3 5.3c-.5.3-1.1.5-1.8.5zm8.9-2.6A17.4 17.4 0 0 0 22 12s-3.8-7-10-7c-1.4 0-2.6.3-3.8.8l1.6 1.6A4 4 0 0 1 16.6 14l4.3 4.4z" />
              </svg>
            </button>
          </div>

          <div class="input-group">
            <input
              id="reg_confirm"
              name="reg_confirm"
              type="password"
              autocomplete="new-password"
              placeholder=" "
              required
            />
            <label for="reg_confirm">Confirm Password</label>
            <button
              type="button"
              class="toggle-password"
              data-target="reg_confirm"
              aria-label="Show password"
            >
              <svg class="eye-open" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 5c-6.2 0-10 7-10 7s3.8 7 10 7 10-7 10-7-3.8-7-10-7zm0 11a4 4 0 1 1 0-8 4 4 0 0 1 0 8z" />
              </svg>
              <svg class="eye-closed hidden" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M3.3 2 2 3.3l3 3A16.7 16.7 0 0 0 2 12s3.8 7 10 7c2.1 0 3.9-.7 5.4-1.6l3.3 3.3 1.3-1.3L3.3 2zM12 16a4 4 0 0 1-4-4c0-.7.2-1.3.5-1.8l5.3 5.3c-.5.3-1.1.5-1.8.5zm8.9-2.6A17.4 17.4 0 0 0 22 12s-3.8-7-10-7c-1.4 0-2.6.3-3.8.8l1.6 1.6A4 4 0 0 1 16.6 14l4.3 4.4z" />
              </svg>
            </button>
          </div>

          <button type="submit" class="login-button">
            <span class="btn-text">Create Account</span>
            <span class="spinner"></span>
          </button>

          <p class="auth-switch">Already have an account? <a href="?">Sign in</a></p>
        </form>
      </section>
    </main>

    <script>
      // Toggle password visibility
      document.querySelectorAll('.toggle-password').forEach(function(button) {
        button.addEventListener('click', function() {
          var targetId = this.getAttribute('data-target');
          var targetInput = document.getElementById(targetId);
          if (!targetInput) return;
          
          var isPassword = targetInput.type === 'password';
          targetInput.type = isPassword ? 'text' : 'password';
          
          var eyeOpen = this.querySelector('.eye-open');
          var eyeClosed = this.querySelector('.eye-closed');
          if (eyeOpen && eyeClosed) {
            eyeOpen.classList.toggle('hidden', isPassword);
            eyeClosed.classList.toggle('hidden', !isPassword);
          }
        });
      });

      // Add loading effect on form submit
      document.getElementById('loginForm').addEventListener('submit', function() {
        var btn = this.querySelector('.login-button');
        btn.classList.add('loading');
        btn.querySelector('.btn-text').textContent = 'Signing in...';
      });

      document.getElementById('registerForm').addEventListener('submit', function() {
        var btn = this.querySelector('.login-button');
        btn.classList.add('loading');
        btn.querySelector('.btn-text').textContent = 'Creating account...';
      });
    </script>
  </body>
</html>

