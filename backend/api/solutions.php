<?php
require_once '../config/config.php';
require_once '../config/db.php';

requireLogin();
checkRole(['admin', 'subadmin', 'worker']);

header('Content-Type: application/json');

switch ($_SERVER['REQUEST_METHOD']) {
    case 'GET':
        global $pdo;
        
        $query = "SELECT * FROM solutions";
        if (!empty($_GET['category'])) {
            $query .= " WHERE category = ?";
            $stmt = $pdo->prepare($query);
            $stmt->execute([$_GET['category']]);
        } else {
            $stmt = $pdo->query($query);
        }
        
        $solutions = $stmt->fetchAll();
        sendJsonResponse($solutions);
        break;
        
    case 'POST':
        checkRole(['admin', 'subadmin']);
        
        $input = json_decode(file_get_contents('php://input'), true);
        $title = validateInput($input['title'] ?? '');
        $description = validateInput($input['description'] ?? '');
        $category = validateInput($input['category'] ?? '');
        $steps = validateInput($input['steps'] ?? '');
        $time = validateInput($input['time'] ?? '');
        
        if (empty($title) || empty($description) || empty($category)) {
            sendJsonResponse(['error' => 'Required fields missing'], 400);
        }
        
        global $pdo;
        $solId = generateId('SOL', 'solutions', 'solution_id');
        
        $stmt = $pdo->prepare("INSERT INTO solutions (solution_id, title, description, category, steps, time) VALUES (?, ?, ?, ?, ?, ?)");
        $stmt->execute([$solId, $title, $description, $category, $steps, $time]);
        
        sendJsonResponse(['success' => true, 'solution_id' => $solId]);
        break;
}
?>