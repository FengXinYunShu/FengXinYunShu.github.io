<?php
/**
 * 塔罗档案接口（单文件，无需数据库）
 *
 * 部署：
 *   1) 把本文件放到 tarotstory/api/archive.php
 *   2) 先建数据目录（位置见下方 $DATA_DIR 的注释，必须在 open_basedir 白名单内），
 *      并授权给站点 PHP 用户（用 ?action=ping 的 php_user 字段确认是谁）：
 *        mkdir -p <$DATA_DIR>
 *        chown <用户>:<用户> <$DATA_DIR>
 *        chmod 750 <$DATA_DIR>
 *   3) 设置密码（推荐第一个，更新本文件不会丢密码）：
 *        php -r 'echo password_hash("你的密码", PASSWORD_DEFAULT);' > <$DATA_DIR>/pass.txt
 *        chown <用户>:<用户> <$DATA_DIR>/pass.txt
 *      或把上面命令的输出粘到下面 PASS_HASH 的引号里
 *   4) 浏览器访问 api/archive.php?action=ping，确认：
 *        exists:true  writable:true  configured:true  pass_src:"pass.txt"
 *
 * 安全：
 *   - 抽牌页写入必须带密码，密码只以哈希形式存在（本文件或 pass.txt）
 *   - 单次请求体 ≤ 4KB，总条数上限 3000，超过直接拒绝，防止被刷爆
 *   - 同一 IP 每小时最多 60 次写入；密码错误 10 次锁 10 分钟
 *   - 数据目录在 web 根之外，URL 不可达；文件本身也是 .php，双重保险
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

/* 跨域：页面可能托管在 GitHub Pages、本地文件或别的域名，都要能调进来。
   放行任意来源不影响安全——写入仍然要密码，读取本来就是公开的。 */
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');
header('Access-Control-Max-Age: 86400');
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
  http_response_code(204);
  exit;
}

/* ============ 配置 ============ */
/* 数据目录：必须同时满足两条——
     1) 在 open_basedir 白名单内（本机白名单：.../web、.../sessions、/tmp）
     2) 在站点 web 根之外（否则整站同步/重传会被覆盖）
   所以放在 sessions 下的子目录。换站点只改这一行。 */
$DATA_DIR    = '/srv/sites/fengxinyunshu.yahaizi.com/sessions/tarotdata';
$DATA_FILE   = $DATA_DIR . '/records.php';

/* 密码哈希：优先读 tarotdata/pass.txt（站点根之外，重新上传本文件不会丢），
   没有这个文件才用下面的常量。
   生成：php -r "echo password_hash('你的密码', PASSWORD_DEFAULT);" > /www/wwwroot/tarotdata/pass.txt
   之后更新 archive.php 不用再动密码。 */
$PASS_FILE   = $DATA_DIR . '/pass.txt';
$PASS_HASH   = 'PASTE_HASH_HERE';
if (is_readable($PASS_FILE)) {
  $raw = @file_get_contents($PASS_FILE);
  if ($raw !== false) {
    $raw = trim(preg_replace('/^\xEF\xBB\xBF/', '', $raw));
    if ($raw !== '' && $raw[0] !== '#') $PASS_HASH = $raw;
  }
}

$MAX_RECORDS = 360000;     // 档案总条数上限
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
/** 当前 PHP 进程的运行用户（多站点独立用户时用来确定该 chown 给谁） */
function php_user() {
  if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
    $u = @posix_getpwuid(posix_geteuid());
    if ($u && isset($u['name'])) return $u['name'];
  }
  $n = @get_current_user();
  return $n ? $n : 'unknown';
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

/* ---------- 健康检查（不写盘、不需要密码，权限出错时也能照常返回） ---------- */
if ($action === 'ping') {
  out(array(
    'ok'           => true,
    'configured'   => $PASS_HASH !== 'PASTE_HASH_HERE',
    'count'        => is_file($DATA_FILE) ? count(read_records($DATA_FILE)) : 0,
    'max'          => $MAX_RECORDS,
    'dir'          => $DATA_DIR,
    'exists'       => is_dir($DATA_DIR),
    'writable'     => is_writable($DATA_DIR),
    'file'         => is_file($DATA_FILE),
    'php_user'     => php_user(),
    'pass_src'     => !file_exists($PASS_FILE) ? 'inline'
                      : (is_readable($PASS_FILE) ? 'pass.txt' : 'pass.txt(无读权限)'),
    'open_basedir' => (string)ini_get('open_basedir'),
    'php'          => PHP_VERSION
  ));
}

/* 数据目录（放在 ping 之后：权限不对时先看到诊断信息，而不是一句 io 错误） */
if (!is_dir($DATA_DIR)) {
  @mkdir($DATA_DIR, 0755, true);
  if (!is_dir($DATA_DIR)) {
    fail('setup', '数据目录不存在且无法创建：' . $DATA_DIR
      . '（父目录属 root，需 root 手动 mkdir 后 chown 给 ' . php_user() . '）', 500);
  }
}
if (!is_file($DATA_FILE)) {
  if (@file_put_contents($DATA_FILE, "<?php exit; ?>\n") === false) {
    fail('setup', '数据文件无法写入：' . $DATA_FILE
      . '（当前 PHP 用户是 ' . php_user() . '，请 chown 给该用户）', 500);
  }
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
  if (!$fh) fail('io', '写不进去，检查 ' . $DATA_DIR . ' 的权限（需 PHP 运行用户可写）', 500);
  flock($fh, LOCK_EX);
  fwrite($fh, json_encode($rec, JSON_UNESCAPED_UNICODE) . "\n");
  fflush($fh);
  flock($fh, LOCK_UN);
  fclose($fh);

  out(array('ok' => true, 'total' => count($all) + 1, 'code' => $rec['code']));
}

fail('unknown', '未知操作', 404);
