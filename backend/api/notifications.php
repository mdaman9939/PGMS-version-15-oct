<?php
require_once '../config/config.php';
require_once '../config/db.php';

requireLogin();
$user = getCurrentUser();

header('Content-Type: application/json');

switch ($_SERVER['REQUEST_METHOD']) {
    case 'GET':
        global $pdo;
        $userId = $user['id'];
        
        // Fetch user-specific and system-wide notifications
        $stmt = $pdo->prepare("SELECT * FROM notifications 
                               WHERE user_id = ? OR user_id IS NULL 
                               ORDER BY time DESC 
                               LIMIT 50");
        $stmt->execute([$userId]);
        $notifications = $stmt->fetchAll();
        
        // Mark as read for user-specific notifications
        $stmt = $pdo->prepare("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0");
        $stmt->execute([$userId]);
        
        sendJsonResponse($notifications);
        break;
        
    case 'PUT':
        // Mark all as read
        global $pdo;
        $userId = $user['id'];
        
        $stmt = $pdo->prepare("UPDATE notifications SET is_read = 1 WHERE user_id = ? OR user_id IS NULL");
        $stmt->execute([$userId]);
        
        sendJsonResponse(['success' => true]);
        break;
}
?>