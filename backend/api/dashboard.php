<?php
require_once '../config/config.php';
require_once '../config/db.php';

requireLogin();
$user = getCurrentUser();
$role = $user['role'];
$userId = $user['id'];

header('Content-Type: application/json');

global $pdo;
$data = [];

switch ($role) {
    case 'public':
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE submitted_by = ?");
        $stmt->execute([$userId]);
        $data['total'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE submitted_by = ? AND status != 'Resolved'");
        $stmt->execute([$userId]);
        $data['pending'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE submitted_by = ? AND status = 'Resolved'");
        $stmt->execute([$userId]);
        $data['resolved'] = $stmt->fetchColumn();
        break;
        
    case 'worker':
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE assigned_to = ?");
        $stmt->execute([$userId]);
        $data['assigned'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE assigned_to = ? AND status = 'In Progress'");
        $stmt->execute([$userId]);
        $data['in_progress'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE assigned_to = ? AND status = 'Resolved'");
        $stmt->execute([$userId]);
        $data['resolved'] = $stmt->fetchColumn();
        break;
        
    case 'subadmin':
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances");
        $stmt->execute();
        $data['total'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE assigned_to IS NULL");
        $stmt->execute();
        $data['unassigned'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role = 'worker'");
        $stmt->execute();
        $data['team_members'] = $stmt->fetchColumn();
        break;
        
    case 'admin':
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances");
        $stmt->execute();
        $data['total_grievances'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM users");
        $stmt->execute();
        $data['total_users'] = $stmt->fetchColumn();
        
        $stmt = $pdo->prepare("SELECT COUNT(*) FROM grievances WHERE status = 'Resolved'");
        $stmt->execute();
        $resolved = $stmt->fetchColumn();
        $data['resolution_rate'] = $data['total_grievances'] > 0 ? round(($resolved / $data['total_grievances']) * 100) : 0;
        break;
}

sendJsonResponse($data);
?>