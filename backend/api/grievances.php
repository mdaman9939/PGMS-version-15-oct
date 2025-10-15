<?php
require_once '../config/config.php';
require_once '../config/db.php';

// ✅ CORS function define karo - auth.php ki tarah
function setCorsHeaders() {
    $allowed_origins = [
        'http://localhost:3000',
        'http://127.0.0.1:3000', 
        'http://localhost:8080',
        'http://127.0.0.1:5500',
        'http://localhost:5500',
        'http://localhost'
    ];
    
    $http_origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    
    if (in_array($http_origin, $allowed_origins)) {
        header("Access-Control-Allow-Origin: $http_origin");
    } else {
        header("Access-Control-Allow-Origin: http://localhost");
    }
    
    header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With");
    header("Access-Control-Allow-Credentials: true");
}

// ✅ CORS headers set karo
setCorsHeaders();

// ✅ Preflight request handle karo
if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    http_response_code(200);
    exit();
}

// ✅ TOKEN VERIFICATION FUNCTION (Yeh add karo)
function verifyAuthToken($token) {
    try {
        $tokenParts = explode('.', $token);
        if (count($tokenParts) != 3) {
            return false;
        }
        
        list($base64UrlHeader, $base64UrlPayload, $base64UrlSignature) = $tokenParts;
        
        $signature = hash_hmac('sha256', $base64UrlHeader . "." . $base64UrlPayload, JWT_SECRET, true);
        $base64UrlSignatureToVerify = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($signature));
        
        if ($base64UrlSignature !== $base64UrlSignatureToVerify) {
            return false;
        }
        
        $payload = json_decode(base64_decode(str_replace(['-', '_'], ['+', '/'], $base64UrlPayload)), true);
        
        // Check if token expired
        if (isset($payload['exp']) && $payload['exp'] < time()) {
            return false;
        }
        
        return $payload;
    } catch (Exception $e) {
        return false;
    }
}

// ✅ TOKEN SE USER AUTHENTICATE KARO (Yeh add karo)
function authenticateByToken() {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? '';
    
    error_log("=== GRIEVANCES TOKEN AUTH DEBUG ===");
    error_log("Authorization Header: " . $authHeader);
    
    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        $token = $matches[1];
        error_log("Token Received: " . substr($token, 0, 50) . "...");
        
        $tokenData = verifyAuthToken($token);
        
        if ($tokenData && isset($tokenData['user_id'])) {
            // Token valid hai, user data fetch karo
            $user = getUserById($tokenData['user_id']);
            if ($user) {
                error_log("✅ User authenticated via token: " . $user['username']);
                return $user;
            } else {
                error_log("❌ User not found for ID: " . $tokenData['user_id']);
            }
        } else {
            error_log("❌ Token verification failed");
        }
    } else {
        error_log("❌ No Bearer token found in header");
        error_log("❌ All headers: " . print_r($headers, true));
    }
    
    // Agar token invalid hai toh error send karo
    sendJsonResponse([
        'error' => 'Authentication required. Please login again.', 
        'debug' => [
            'auth_header_received' => $authHeader,
            'message' => 'No valid token found'
        ]
    ], 401);
    exit();
}

// ✅ GET USER BY ID FUNCTION (Yeh add karo)
function getUserById($id) {
    global $pdo;
    try {
        $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
        $stmt->execute([$id]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user) {
            // Remove sensitive data
            unset($user['password']);
        }
        
        return $user;
    } catch (Exception $e) {
        error_log("Get user by ID error: " . $e->getMessage());
        return false;
    }
}

// ✅ TOKEN-BASED ROLE CHECK FUNCTION (Yeh add karo)
function checkRoleToken($allowedRoles, $user) {
    if (!in_array($user['role'], $allowedRoles)) {
        sendJsonResponse(['error' => 'Insufficient permissions. Your role: ' . $user['role']], 403);
        exit();
    }
    return $user;
}

// ✅ TOKEN-BASED AUTHENTICATION USE KARO (Yeh line change karo)
$user = authenticateByToken();

error_log("✅ GRIEVANCES: User authenticated via token - " . $user['username'] . " (Role: " . $user['role'] . ")");

// ✅ Ab aapka existing code bilkul VASE HI use karo, bus function calls change karo
switch ($_SERVER['REQUEST_METHOD']) {
    case 'GET':
        // Fetch grievances based on role
        global $pdo;
        $role = $user['role'];
        $userId = $user['id'];
        
        error_log("✅ GRIEVANCES GET: Role - $role, User ID - $userId");
        
        $query = "SELECT g.*, 
                  u1.username as submitted_by_username, u1.name as submitted_by_name,
                  u2.username as assigned_to_username, u2.name as assigned_to_name
                  FROM grievances g 
                  LEFT JOIN users u1 ON g.submitted_by = u1.id 
                  LEFT JOIN users u2 ON g.assigned_to = u2.id";
        
        $params = [];
        
        if ($role === 'public') {
            $query .= " WHERE g.submitted_by = ?";
            $params[] = $userId;
        } elseif ($role === 'worker') {
            $query .= " WHERE g.assigned_to = ? OR g.assigned_to IS NULL";
            $params[] = $userId;
        } else {
            // Admin aur subadmin ke liye WHERE clause nahi hai
            $query .= " WHERE 1=1";
        }
        
        // Add filters if provided
        if (!empty($_GET['status'])) {
            $query .= " AND g.status = ?";
            $params[] = $_GET['status'];
        }
        
        if (!empty($_GET['category'])) {
            $query .= " AND g.category = ?";
            $params[] = $_GET['category'];
        }
        
        if (!empty($_GET['search'])) {
            $search = "%{$_GET['search']}%";
            $query .= " AND (g.title LIKE ? OR g.description LIKE ?)";
            $params[] = $search;
            $params[] = $search;
        }
        
        $query .= " ORDER BY g.created_at DESC";
        
        $stmt = $pdo->prepare($query);
        $stmt->execute($params);
        $grievances = $stmt->fetchAll();
        
        // Fetch comments count for each grievance
        foreach ($grievances as &$grievance) {
            $stmt = $pdo->prepare("SELECT COUNT(*) FROM comments WHERE grievance_id = ?");
            $stmt->execute([$grievance['id']]);
            $grievance['comments_count'] = $stmt->fetchColumn();
        }
        
        sendJsonResponse(['success' => true, 'grievances' => $grievances]);
        break;
        
    case 'POST':
        // ✅ TOKEN-BASED ROLE CHECK (Yeh line change karo)
        checkRoleToken(['public'], $user);

        // ✅ DEBUG: Check what data is coming
        error_log("=== GRIEVANCES POST REQUEST ===");
        error_log("Content-Type: " . ($_SERVER['CONTENT_TYPE'] ?? 'NOT SET'));
        error_log("POST Data: " . print_r($_POST, true));
        error_log("FILES Data: " . print_r($_FILES, true));
        error_log("User making request: " . $user['username'] . " (ID: " . $user['id'] . ")");

        // ✅ FormData handle karo - Content-Type check mat karo
        $title = validateInput($_POST['title'] ?? '');
        $description = validateInput($_POST['description'] ?? '');
        $category = validateInput($_POST['category'] ?? '');
        $priority = validateInput($_POST['priority'] ?? '');

        error_log("Form values - Title: $title, Desc: $description, Category: $category, Priority: $priority");

        if (empty($title) || empty($description) || empty($category) || empty($priority)) {
            sendJsonResponse(['error' => 'All fields required: Title, Description, Category, Priority'], 400);
        }

        global $pdo;
        $grvId = generateId('GRV', 'grievances', 'grievance_id');
        $date = date('Y-m-d');
        $userId = $user['id'];

        error_log("Creating grievance - ID: $grvId, User ID: $userId");

        // Handle file upload
        $filePath = null;
        if (isset($_FILES['file']) && $_FILES['file']['error'] === UPLOAD_ERR_OK) {
            $filePath = uploadFile($_FILES['file'], $grvId);
            error_log("File uploaded: $filePath");
        } else {
            error_log("No file uploaded or file error: " . ($_FILES['file']['error'] ?? 'NO_FILE'));
        }

        try {
            $stmt = $pdo->prepare("INSERT INTO grievances (grievance_id, title, description, category, priority, status, date, submitted_by, file_path) VALUES (?, ?, ?, ?, ?, 'New', ?, ?, ?)");
            $result = $stmt->execute([$grvId, $title, $description, $category, $priority, $date, $userId, $filePath]);

            if ($result) {
                error_log("✅ Grievance inserted successfully: $grvId");
                addNotification(null, 'New Grievance', "New grievance $grvId submitted", 'info');
                sendJsonResponse([
                    'success' => true, 
                    'grievance_id' => $grvId,
                    'message' => 'Grievance submitted successfully',
                    'debug' => [
                        'user_id' => $userId,
                        'title' => $title,
                        'authenticated_via' => 'token'
                    ]
                ]);
            } else {
                error_log("❌ Grievance insertion failed");
                sendJsonResponse(['error' => 'Database insertion failed'], 500);
            }
        } catch (Exception $e) {
            error_log("❌ Database error: " . $e->getMessage());
            sendJsonResponse(['error' => 'Database error: ' . $e->getMessage()], 500);
        }
        break;
        
    case 'PUT':
        // Update grievance (status, assignment, etc.)
        $input = json_decode(file_get_contents('php://input'), true);
        $grvId = $input['grievance_id'] ?? '';
        $action = $input['action'] ?? '';
        
        if (empty($grvId) || empty($action)) {
            sendJsonResponse(['error' => 'Grievance ID and action required'], 400);
        }
        
        global $pdo;
        
        switch ($action) {
            case 'assign':
                // ✅ TOKEN-BASED ROLE CHECK (Yeh line change karo)
                checkRoleToken(['admin', 'subadmin'], $user);
                
                $workerId = $input['worker_id'] ?? '';
                
                $stmt = $pdo->prepare("UPDATE grievances SET assigned_to = ?, status = 'Assigned' WHERE grievance_id = ?");
                $stmt->execute([$workerId, $grvId]);
                
                addNotification($workerId, 'Grievance Assigned', "Grievance $grvId assigned to you", 'warning');
                break;
                
            case 'update_status':
                // ✅ TOKEN-BASED ROLE CHECK (Yeh line change karo)
                checkRoleToken(['worker'], $user);
                
                $newStatus = $input['status'] ?? '';
                
                // Verify assignment
                $stmt = $pdo->prepare("SELECT assigned_to FROM grievances WHERE grievance_id = ?");
                $stmt->execute([$grvId]);
                $assignedTo = $stmt->fetchColumn();
                
                if ($assignedTo != $user['id']) {
                    sendJsonResponse(['error' => 'Not authorized to update this grievance'], 403);
                }
                
                $stmt = $pdo->prepare("UPDATE grievances SET status = ? WHERE grievance_id = ?");
                $stmt->execute([$newStatus, $grvId]);
                
                addNotification(null, 'Status Updated', "Grievance $grvId status: $newStatus", 'info');
                break;
        }
        
        sendJsonResponse(['success' => true]);
        break;

    case 'DELETE':
        // ✅ TOKEN-BASED ROLE CHECK (Yeh line change karo)
        checkRoleToken(['admin', 'subadmin'], $user);
        
        $input = json_decode(file_get_contents('php://input'), true);
        $grvId = $input['grievance_id'] ?? '';
        
        if (empty($grvId)) {
            sendJsonResponse(['error' => 'Grievance ID required'], 400);
        }
        
        global $pdo;
        $stmt = $pdo->prepare("DELETE FROM grievances WHERE grievance_id = ?");
        $stmt->execute([$grvId]);
        
        sendJsonResponse(['success' => true, 'message' => 'Grievance deleted']);
        break;
}

// ✅ Helper function for base64 file handling
function handleBase64File($base64Data, $grvId, $fileName) {
    $uploadDir = '../uploads/grievances/';
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0777, true);
    }
    
    // Extract file extension from base64 data or use default
    $extension = 'pdf';
    if (preg_match('/^data:([a-zA-Z]+\/[a-zA-Z]+);base64,/', $base64Data, $matches)) {
        $mime = $matches[1];
        $extension = mimeToExtension($mime);
    }
    
    $filePath = $uploadDir . $grvId . '_' . sanitizeFileName($fileName) . '.' . $extension;
    
    // Remove data URI prefix if present
    $base64Data = preg_replace('/^data:[a-zA-Z]+\/[a-zA-Z]+;base64,/', '', $base64Data);
    
    // Decode and save
    $fileData = base64_decode($base64Data);
    file_put_contents($filePath, $fileData);
    
    return $filePath;
}

// ✅ MIME type to extension conversion
function mimeToExtension($mime) {
    $mimeMap = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/gif' => 'gif',
        'application/pdf' => 'pdf',
        'application/msword' => 'doc',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document' => 'docx',
        'text/plain' => 'txt'
    ];
    
    return $mimeMap[$mime] ?? 'bin';
}

// ✅ File name sanitization
function sanitizeFileName($fileName) {
    return preg_replace('/[^a-zA-Z0-9_-]/', '_', $fileName);
}
?>