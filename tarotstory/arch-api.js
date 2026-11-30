/* 档案接口地址（写入 + 读取）。
 *
 * 同站部署（页面和 api/ 在同一个域名下）→ 留空，自动用 api/archive.php。
 *
 * 页面同步到别处（GitHub Pages、本地文件、另一个子域名）→ 必须填 VPS 的绝对地址，
 * 否则页面找不到接口。例如：
 *
 *   window.TAROT_API = 'https://tarot.example.com/tarotstory/api/archive.php';
 *
 * 注意：
 *   - 必须 https。https 页面请求 http 接口会被浏览器以 mixed content 拦掉。
 *   - 地址是公开的，无所谓泄露；写入仍然要密码，服务端校验。
 *   - 接口已开 CORS（Access-Control-Allow-Origin: *），跨域调用不用额外配置。
 * 同站设定：
 *   window.TAROT_API = window.TAROT_API || '';
 */
window.TAROT_API = 'https://fengxinyunshu.yahaizi.com/tarotstory/api/archive.php';
