<?php
require_once '../config/config.php';
require_once '../config/db.php';

requireLogin();
checkRole(['admin', 'subadmin', 'worker', 'public']);

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $grvId = $_GET['id'] ?? '';
    
    if (empty($grvId)) {
        sendJsonResponse(['error' => 'Grievance ID required'], 400);
    }
    
    global $pdo;
    
    // Fetch grievance details
    $stmt = $pdo->prepare("SELECT g.*, 
                           u1.username as submitted_by_username, u1.name as submitted_by_name,
                           u2.username as assigned_to_username, u2.name as assigned_to_name
                           FROM grievances g 
                           LEFT JOIN users u1 ON g.submitted_by = u1.id 
                           LEFT JOIN users u2 ON g.assigned_to = u2.id
                           WHERE g.grievance_id = ?");
    $stmt->execute([$grvId]);
    $grievance = $stmt->fetch();
    
    if (!$grievance) {
        sendJsonResponse(['error' => 'Grievance not found'], 404);
    }
    
    // Check access
    $user = getCurrentUser();
    $role = $user['role'];
    $userId = $user['id'];
    
    if ($role === 'public' && $grievance['submitted_by'] != $userId) {
        sendJsonResponse(['error' => 'Access denied'], 403);
    }
    
    if ($role === 'worker' && $grievance['assigned_to'] != $userId && $grievance['assigned_to'] !== null) {
        sendJsonResponse(['error' => 'Access denied'], 403);
    }
    
    // Fetch comments
    $stmt = $pdo->prepare("SELECT c.*, u.username, u.name 
                           FROM comments c 
                           JOIN users u ON c.user_id = u.id 
                           WHERE c.grievance_id = ? 
                           ORDER BY c.timestamp DESC");
    $stmt->execute([$grievance['id']]);
    $grievance['comments'] = $stmt->fetchAll();
    
    sendJsonResponse($grievance);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Add comment
    checkRole(['worker']);
    
    $input = json_decode(file_get_contents('php://input'), true);
    $grvId = $input['grievance_id'] ?? '';
    $text = validateInput($input['text'] ?? '');
    
    if (empty($grvId) || empty($text)) {
        sendJsonResponse(['error' => 'Grievance ID and text required'], 400);
    }
    
    global $pdo;
    $userId = getCurrentUser()['id'];
    
    // Verify assignment
    $stmt = $pdo->prepare("SELECT id, assigned_to FROM grievances WHERE grievance_id = ?");
    $stmt->execute([$grvId]);
    $grievance = $stmt->fetch();
    
    if (!$grievance || $grievance['assigned_to'] != $userId) {
        sendJsonResponse(['error' => 'Not authorized'], 403);
    }
    
    $stmt = $pdo->prepare("INSERT INTO comments (grievance_id, user_id, text) VALUES (?, ?, ?)");
    $stmt->execute([$grievance['id'], $userId, $text]);
    
    sendJsonResponse(['success' => true]);
}
?>