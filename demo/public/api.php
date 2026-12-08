<?php
declare(strict_types=1);
require dirname(__DIR__).'/core.php';
header('Content-Type: application/json; charset=utf-8');header('Cache-Control: no-store');header('X-Content-Type-Options: nosniff');
function send(array $r): never {http_response_code($r[0]);echo json_encode($r[1],JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);exit;}
if(($_SERVER['REMOTE_ADDR']??'')!=='127.0.0.1'||($_SERVER['HTTP_HOST']??'')!=='127.0.0.1:8088')send(fail(403,'Loopback only'));
ini_set('session.use_strict_mode','1');ini_set('session.use_only_cookies','1');session_name('CSDEMO03');session_set_cookie_params(['lifetime'=>0,'path'=>'/','httponly'=>true,'samesite'=>'Strict','secure'=>false]);session_start();
$method=$_SERVER['REQUEST_METHOD']??'';$route=$_GET['route']??'';
if(!is_string($route))send(fail(400,'Invalid route'));
if($method==='POST'){
 if(($_SERVER['HTTP_ORIGIN']??'')!=='http://127.0.0.1:8088'||!str_starts_with($_SERVER['CONTENT_TYPE']??'','application/json'))send(fail(403,'Origin or content type rejected'));
 $raw=file_get_contents('php://input',false,null,0,8193);if($raw===false||strlen($raw)>8192)send(fail(413,'Input too large'));
 try{$in=json_decode($raw,true,16,JSON_THROW_ON_ERROR);}catch(JsonException){send(fail(400,'Invalid JSON'));}if(!is_array($in))send(fail(422,'Invalid input'));
}
if($route==='login'&&$method==='POST'){
 $code=getenv('CYBERSHIELD_DEMO_CODE');$given=$in['code']??null;$role=$in['role']??null;
 if(!is_string($code)||strlen($code)<24)send(fail(503,'Demo not configured'));
 if(!is_string($given)||!hash_equals($code,$given)||!in_array($role,['ADMIN','SOC_ANALYST','AUDITOR'],true))send(fail(401,'Invalid demo access'));
 session_regenerate_id(true);$_SESSION=['role'=>$role,'csrf'=>bin2hex(random_bytes(32)),'state'=>fixture(),'last'=>time()];send(response(200,['role'=>$role,'csrf'=>$_SESSION['csrf']]));
}
if(!isset($_SESSION['role'],$_SESSION['csrf'],$_SESSION['state'],$_SESSION['last'])||time()-$_SESSION['last']>1800){$_SESSION=[];send(fail(401,'Demo sign-in required'));}
$_SESSION['last']=time();$role=$_SESSION['role'];
if($method==='POST'&&!hash_equals($_SESSION['csrf'],$_SERVER['HTTP_X_CSRF_TOKEN']??''))send(fail(403,'CSRF rejected'));
if($route==='logout'&&$method==='POST'){$_SESSION=[];session_destroy();send(response(200,['ok'=>true]));}
if($route==='session'&&$method==='GET')send(response(200,['role'=>$role,'csrf'=>$_SESSION['csrf']]));
if($route==='incidents'&&$method==='GET'){
 $cases=array_values($_SESSION['state']['cases']);foreach($cases as &$c){unset($c['notes']);}unset($c);send(response(200,['incidents'=>$cases]));}
if($route==='incident'&&$method==='GET'){$id=$_GET['id']??null;if(!is_string($id)||!isset($_SESSION['state']['cases'][$id]))send(fail(404,'Incident not found'));$c=$_SESSION['state']['cases'][$id];if($role==='AUDITOR'||($role==='SOC_ANALYST'&&$c['assignee']!=='SOC Analyst'))unset($c['notes']);send(response(200,['incident'=>$c]));}
if($route==='mutate'&&$method==='POST')send(mutate($_SESSION['state'],$role,$in));
send(fail(404,'Route not found'));
