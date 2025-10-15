<?php
require_once 'config.php';

function generateId($prefix, $table, $column) {
    global $pdo;
    $stmt = $pdo->query("SELECT $column FROM $table ORDER BY id DESC LIMIT 1");
    $lastId = $stmt->fetchColumn();
    
    if ($lastId) {
        $num = (int)substr($lastId, strlen($prefix)) + 1;
    } else {
        $num = 1;
    }
    
    return $prefix . str_pad($num, 3, '0', STR_PAD_LEFT);
}

function addNotification($userId, $title, $message, $type = 'info') {
    global $pdo;
    $notifId = generateId('NOT', 'notifications', 'notification_id');
    
    $stmt = $pdo->prepare("INSERT INTO notifications (notification_id, user_id, title, message, type, is_read) VALUES (?, ?, ?, ?, ?, 0)");
    $stmt->execute([$notifId, $userId, $title, $message, $type]);
}

function checkRole($allowedRoles) {
    $user = getCurrentUser();
    if (!isLoggedIn() || !in_array($user['role'], (array)$allowedRoles)) {
        http_response_code(403);
        sendJsonResponse(['error' => 'Access denied']);
    }
    return $user;
}

function getUserByUsername($username) {
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = ?");
    $stmt->execute([$username]);
    return $stmt->fetch();
}

function hashPassword($password) {
    return password_hash($password, PASSWORD_DEFAULT);
}

function uploadFile($file, $grievanceId) {
    if ($file['error'] !== UPLOAD_ERR_OK) {
        return null;
    }
    
    $allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
    $maxSize = 5 * 1024 * 1024; // 5MB
    
    if (!in_array($file['type'], $allowedTypes) || $file['size'] > $maxSize) {
        return null;
    }
    
    $fileExtension = pathinfo($file['name'], PATHINFO_EXTENSION);
    $fileName = $grievanceId . '_' . time() . '.' . $fileExtension;
    $filePath = UPLOAD_DIR . $fileName;
    
    if (move_uploaded_file($file['tmp_name'], $filePath)) {
        return $fileName;
    }
    
    return null;
}
?>