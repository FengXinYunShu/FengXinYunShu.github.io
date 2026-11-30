<?php
/**
 * 塔罗档案接口（单文件，无需数据库）
 *
 * 部署：
 *   1) 把本文件放到 tarotstory/api/archive.php
 *   2) 生成密码哈希，把结果粘到下面 PASS_HASH：
 *        php -r "echo password_hash('你的密码', PASSWORD_DEFAULT), PHP_EOL;"
 *   3) 确保 api/data/ 可写（一般自动创建；宝塔请给 www 用户写权限）
 *   4) 浏览器访问 api/archive.php?action=ping 看到 {"ok":true...} 即成功
 *
 * 安全：
 *   - 抽牌页写入必须带密码，密码只以哈希形式存在本文件里
 *   - 单次请求体 ≤ 4KB，总条数上限 3000，超过直接拒绝，防止被刷爆
 *   - 同一 IP 每小时最多 60 次写入；密码错误 10 次锁 10 分钟
 *   - 数据文件是 .php，就算被直接访问也只会输出空白
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

/* ============ 配置 ============ */
$PASS_HASH   = '$2y$12$Wt0s6BEmaf8oxSkedS..xutEK9OM.Xv8KDH4xMIe8dfxanFBrvouO';
$DATA_DIR    = '/srv/sites/runhouwang.yahaizi.com/web/mdbox/www/tarotstory/api/data';
$DATA_FILE   = $DATA_DIR . '/records.php';
$MAX_RECORDS = 365000;     // 档案总条数上限
$MAX_BODY    = 4096;     // 单条记录请求体上限（字节）
$PER_PAGE    = 50;       // 档案页每页条数
$WRITE_PER_HOUR = 60;    // 单 IP 每小时写入次数
$FAIL_LIMIT  = 10;       // 单 IP 10 分钟内密码错误次数上限
$FAIL_WINDOW = 600;

/* ============ 基础函数 ============ */
function out($arr) {
  echo json_encode($arr, JSON_UNESCAPED_UNICODE);
  exit;
}
function fail($code, $msg, $http = 400) {
  http_response_code($http);
  out(array('ok' => false, 'err' => $code, 'msg' => $msg));
}
function client_ip() {
  return isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '0.0.0.0';
}

/** 滑动窗口限流：返回 true 表示放行 */
function throttle($dir, $name, $limit, $window, $ip) {
  $f = $dir . '/rl_' . $name . '_' . sha1($ip) . '.json';
  $now = time();
  $arr = array();
  if (is_file($f)) {
    $raw = @file_get_contents($f);
    $tmp = json_decode($raw, true);
    if (is_array($tmp)) $arr = $tmp;
  }
  $keep = array();
  foreach ($arr as $t) {
    if ((int)$t > $now - $window) $keep[] = (int)$t;
  }
  if (count($keep) >= $limit) return false;
  $keep[] = $now;
  @file_put_contents($f, json_encode($keep), LOCK_EX);
  return true;
}

/** 密码错误计数：只记失败，成功时清零 */
function fail_file($dir, $ip) {
  return $dir . '/rl_f_' . sha1($ip) . '.json';
}
function fail_locked($dir, $ip, $limit, $window) {
  $f = fail_file($dir, $ip);
  if (!is_file($f)) return false;
  $arr = json_decode(@file_get_contents($f), true);
  if (!is_array($arr)) return false;
  $now = time();
  $n = 0;
  foreach ($arr as $t) if ((int)$t > $now - $window) $n++;
  return $n >= $limit;
}
function fail_inc($dir, $ip) {
  $f = fail_file($dir, $ip);
  $now = time();
  $arr = array();
  if (is_file($f)) {
    $tmp = json_decode(@file_get_contents($f), true);
    if (is_array($tmp)) $arr = $tmp;
  }
  $arr[] = $now;
  @file_put_contents($f, json_encode($arr), LOCK_EX);
}
function fail_clear($dir, $ip) {
  @unlink(fail_file($dir, $ip));
}

function read_records($file) {
  $out = array();
  if (!is_file($file)) return $out;
  $fh = @fopen($file, 'r');
  if (!$fh) return $out;
  while (($line = fgets($fh)) !== false) {
    $line = trim($line);
    if ($line === '' || strpos($line, '<?php') === 0) continue;
    $r = json_decode($line, true);
    if (is_array($r) && isset($r['t'], $r['code'])) $out[] = $r;
  }
  fclose($fh);
  return $out;
}

/** 只保留白名单字段，顺带做范围校验，挡住垃圾数据 */
function clean_record($r) {
  if (!is_array($r)) return null;

  $seed = isset($r['seed']) && is_string($r['seed']) ? $r['seed'] : '';
  if (!preg_match('/^[0-9a-f]{64}$/', $seed)) return null;

  $code = isset($r['code']) ? strtoupper((string)$r['code']) : '';
  if (!preg_match('/^[0-9A-F]{8}$/', $code)) return null;

  $t = isset($r['t']) ? (int)$r['t'] : 0;
  if ($t < 1500000000000 || $t > 4102444800000) return null;

  $picks = isset($r['picks']) && is_array($r['picks']) ? $r['picks'] : array();
  if (count($picks) !== 7) return null;
  $p = array();
  foreach ($picks as $it) {
    if (!is_array($it) || count($it) < 2) return null;
    $pos = (int)$it[0];
    $tm  = (int)$it[1];
    if ($pos < 0 || $pos > 77) return null;
    if ($tm < 1500000000000 || $tm > 4102444800000) return null;
    $p[] = array($pos, $tm);
  }

  $cards = isset($r['cards']) && is_array($r['cards']) ? $r['cards'] : array();
  if (count($cards) !== 7) return null;
  $c = array();
  foreach ($cards as $v) {
    $v = (int)$v;
    if ($v < 0 || $v > 77) return null;
    $c[] = $v;
  }

  $rev = isset($r['rev']) && is_array($r['rev']) ? $r['rev'] : array();
  if (count($rev) !== 7) return null;
  $v2 = array();
  foreach ($rev as $b) $v2[] = $b ? 1 : 0;

  $ring = isset($r['ring']) && is_array($r['ring']) && count($r['ring']) === 2 ? $r['ring'] : array(0, 1);
  $start = (int)$ring[0];
  $dir   = (int)$ring[1] === -1 ? -1 : 1;
  if ($start < 0 || $start > 5) $start = 0;

  $src = isset($r['src']) ? (string)$r['src'] : 'local';
  if (!in_array($src, array('drand', 'random.org', 'local'), true)) $src = 'local';
  $round = isset($r['round']) ? (int)$r['round'] : 0;
  if ($round < 0) $round = 0;

  return array(
    'v'     => 1,
    't'     => $t,
    'code'  => $code,
    'seed'  => $seed,
    'src'   => $src,
    'round' => $round,
    'ring'  => array($start, $dir),
    'rev'   => $v2,
    'picks' => $p,
    'cards' => $c
  );
}

/* ============ 路由 ============ */
$action = isset($_GET['action']) ? $_GET['action'] : 'save';
$ip = client_ip();

/* 数据目录 */
if (!is_dir($DATA_DIR)) @mkdir($DATA_DIR, 0755, true);
if (!is_file($DATA_FILE)) @file_put_contents($DATA_FILE, "<?php exit; ?>\n");

/* ---------- 健康检查（无需密码，部署后先点这个） ---------- */
if ($action === 'ping') {
  $all = read_records($DATA_FILE);
  out(array(
    'ok'         => true,
    'configured' => $PASS_HASH !== 'PASTE_HASH_HERE',
    'count'      => count($all),
    'max'        => $MAX_RECORDS
  ));
}

if ($PASS_HASH === 'PASTE_HASH_HERE') {
  fail('setup', '接口还没配置密码：请按文件顶部说明生成 PASS_HASH', 500);
}

/* ---------- 读取列表 ---------- */
if ($action === 'list') {
  $page = isset($_GET['page']) ? (int)$_GET['page'] : 1;
  if ($page < 1) $page = 1;

  $all = read_records($DATA_FILE);
  $total = count($all);
  $pages = $total > 0 ? (int)ceil($total / $PER_PAGE) : 1;
  if ($page > $pages) $page = $pages;

  $items = array_slice(array_reverse($all), ($page - 1) * $PER_PAGE, $PER_PAGE);
  out(array(
    'ok'    => true,
    'total' => $total,
    'page'  => $page,
    'pages' => $pages,
    'per'   => $PER_PAGE,
    'items' => $items
  ));
}

/* ---------- 写入 ---------- */
if ($action === 'save') {
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('method', '只接受 POST', 405);

  if (!throttle($DATA_DIR, 'w', $WRITE_PER_HOUR, 3600, $ip)) {
    fail('rate', '写入太频繁，稍后再试', 429);
  }

  $body = file_get_contents('php://input');
  if ($body === false || strlen($body) > $MAX_BODY) fail('too_big', '记录过大', 413);

  $in = json_decode($body, true);
  if (!is_array($in)) fail('bad_json', '请求格式错误');
  if (!isset($in['pwd']) || !is_string($in['pwd'])) fail('bad_json', '缺少密码');

  if (fail_locked($DATA_DIR, $ip, $FAIL_LIMIT, $FAIL_WINDOW)) {
    fail('locked', '密码错误次数过多，请 10 分钟后再试', 429);
  }

  if (!password_verify($in['pwd'], $PASS_HASH)) {
    fail_inc($DATA_DIR, $ip);
    usleep(400000);
    fail('auth', '密码不正确', 401);
  }
  fail_clear($DATA_DIR, $ip);

  $rec = isset($in['rec']) ? clean_record($in['rec']) : null;
  if ($rec === null) fail('bad_rec', '记录内容不合法');

  $all = read_records($DATA_FILE);

  foreach ($all as $e) {
    if (isset($e['code']) && $e['code'] === $rec['code']) {
      out(array('ok' => true, 'dup' => true, 'total' => count($all)));
    }
  }

  if (count($all) >= $MAX_RECORDS) {
    fail('full', '档案已达 ' . $MAX_RECORDS . ' 条上限', 507);
  }

  $fh = @fopen($DATA_FILE, 'ab');
  if (!$fh) fail('io', '写不进去，检查 api/data/ 权限', 500);
  flock($fh, LOCK_EX);
  fwrite($fh, json_encode($rec, JSON_UNESCAPED_UNICODE) . "\n");
  fflush($fh);
  flock($fh, LOCK_UN);
  fclose($fh);

  out(array('ok' => true, 'total' => count($all) + 1, 'code' => $rec['code']));
}

fail('unknown', '未知操作', 404);
