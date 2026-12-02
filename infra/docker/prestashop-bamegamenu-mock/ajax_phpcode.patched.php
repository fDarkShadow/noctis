<?php
// Mock of the fixed ajax_phpcode.php: the endpoint still exists but refuses
// to evaluate anything without a valid back-office (employee) token, so the
// `code` parameter never reaches eval().
header('HTTP/1.1 403 Forbidden');
header('Content-Type: text/plain');
echo 'Invalid token';
