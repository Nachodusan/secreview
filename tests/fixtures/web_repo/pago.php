<?php
$body = json_decode(file_get_contents('php://input'), true);
$items = $body['items'] ?? [];
$pref = [
    'items' => array_map(fn($it) => [
        'unit_price' => (float)$it['unit_price'],
        'quantity'   => (int)$it['quantity'],
    ], $items),
];
echo json_encode($pref);
