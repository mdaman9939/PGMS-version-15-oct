<?php
require_once '../config/config.php';
require_once '../config/db.php';

requireLogin();
checkRole(['admin', 'subadmin']);

header('Content-Type: application/json');

switch ($_SERVER['REQUEST_METHOD']) {
    case 'GET':
        global $pdo;
        
        $query = "SELECT id, username, role, name, email, phone, created_at FROM users";
        if (!empty($_GET['role'])) {
            $query .= " WHERE role = ?";
            $stmt = $pdo->prepare($query);
            $stmt->execute([$_GET['role']]);
        } else {
            $stmt = $pdo->query($query);
        }
        
        $users = $stmt->fetchAll();
        sendJsonResponse($users);
        break;
        
    case 'POST':
        checkRole(['admin', 'subadmin']);
        
        $input = json_decode(file_get_contents('php://input'), true);
        $username = validateInput($input['username'] ?? '');
        $password = $input['password'] ?? '';
        $role = validateInput($input['role'] ?? '');
        $name = validateInput($input['name'] ?? '');
        $email = validateInput($input['email'] ?? '');
        $phone = validateInput($input['phone'] ?? '');
        
        if (empty($username) || empty($password) || empty($role) || empty($name) || empty($email)) {
            sendJsonResponse(['error' => 'Required fields missing'], 400);
        }
        
        global $pdo;
        
        // Check if username exists
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $stmt->execute([$username]);
        if ($stmt->fetch()) {
            sendJsonResponse(['error' => 'Username already exists'], 400);
        }
        
        $hashedPassword = hashPassword($password);
        
        $stmt = $pdo->prepare("INSERT INTO users (username, password, role, name, email, phone) VALUES (?, ?, ?, ?, ?, ?)");
        $stmt->execute([$username, $hashedPassword, $role, $name, $email, $phone]);
        
        sendJsonResponse(['success' => true]);
        break;
}
?>