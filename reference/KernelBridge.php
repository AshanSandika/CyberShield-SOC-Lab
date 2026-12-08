<?php
declare(strict_types=1);
namespace CyberShield\WebBridge;
use CyberShield\Repository\{UserId,RoleCode};
use CyberShield\Service\{PrincipalSnapshot,SecureIncidentLifecycleService,SecureAnalystAssignmentService,SecureAssignmentTerminationService};
use CyberShield\Candidate\LedgerNoteService;
use PDO;
use RuntimeException;
use InvalidArgumentException;
use Closure;
use Throwable;

/** Internal adapter, never pass HTTP input as the session or account argument. */
final class Identity {
    public static function resolve(array $session, ?array $account, int $now): array {
        $p=\sessionPrincipal($session,$account,$now);
        if($p===null)throw new RuntimeException('Authentication required');
        // Fixed, reviewed mapping for the synthetic fixture only; not a production identity directory.
        $map=['lab_admin'=>['101','ADMIN'],'lab_analyst'=>['102','SOC_ANALYST'],'lab_auditor'=>['104','AUDITOR']];
        $m=$map[$p['username']]??null;
        if($m===null||$m[1]!==$p['role'])throw new RuntimeException('Identity mapping unavailable');
        return ['id'=>$m[0],'role'=>$m[1]];
    }
}
final class Command {
    private const STATUS=['OPEN','TRIAGED','INVESTIGATING','CONTAINED','RESOLVED','CLOSED'];
    private const SEVERITY=['LOW','MEDIUM','HIGH','CRITICAL'];
    private static function id(mixed $v):bool {return is_string($v)&&preg_match('/\A[1-9][0-9]{0,19}\z/D',$v)===1&&(strlen($v)<20||strcmp($v,'18446744073709551615')<=0);}
    private static function exact(array $input,array $keys):void {if(count($input)!==count($keys)||array_diff($keys,array_keys($input))!==[])throw new InvalidArgumentException('Invalid fields');}
    private static function version(mixed $v):bool {if(!is_string($v)||!preg_match('/\A\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}\z/D',$v))return false;$d=\DateTimeImmutable::createFromFormat('!Y-m-d H:i:s.u',$v,new \DateTimeZone('UTC'));return $d!==false&&$d->format('Y-m-d H:i:s.u')===$v;}
    public static function parse(array $in,string $role):array {
        $op=$in['operation']??null;if(!is_string($op)||!in_array($role,['ADMIN','SOC_ANALYST','AUDITOR'],true))throw new InvalidArgumentException('Invalid operation');
        if($role==='AUDITOR'||($role==='SOC_ANALYST'&&$op!=='note'))throw new RuntimeException('Operation denied');
        $keys=match($op){'note'=>['operation','incidentId','requestId','content'],'transition'=>['operation','incidentId','expectedStatus','targetStatus','expectedUpdatedAt'],'close'=>['operation','incidentId','expectedStatus','expectedUpdatedAt'],'severity'=>['operation','incidentId','expectedSeverity','targetSeverity','expectedUpdatedAt'],'assign'=>['operation','incidentId','analystId'],'end'=>['operation','incidentId','assignmentId'],default=>throw new InvalidArgumentException('Unknown operation')};
        self::exact($in,$keys);if(!self::id($in['incidentId']))throw new InvalidArgumentException('Invalid incident');
        $args=$in;unset($args['operation']);$requestId=null;
        if($op==='note'){if(!is_string($in['requestId'])||!preg_match('/\A[0-9a-f]{32}\z/D',$in['requestId'])||!is_string($in['content'])||trim($in['content'])===''||strlen($in['content'])>4096||!preg_match('//u',$in['content']))throw new InvalidArgumentException('Invalid note');$requestId=$args['requestId'];unset($args['requestId']);}
        if(in_array($op,['transition','close','severity'],true)&&!self::version($in['expectedUpdatedAt']))throw new InvalidArgumentException('Invalid version');
        if(in_array($op,['transition','close'],true)&&!in_array($in['expectedStatus'],self::STATUS,true))throw new InvalidArgumentException('Invalid status');
        if($op==='transition'&&(!in_array($in['targetStatus'],self::STATUS,true)||$in['targetStatus']==='CLOSED'||$in['targetStatus']===$in['expectedStatus']))throw new InvalidArgumentException('Invalid target');
        if($op==='close'&&$in['expectedStatus']!=='RESOLVED')throw new InvalidArgumentException('Close requires RESOLVED');
        if($op==='severity'&&(!in_array($in['expectedSeverity'],self::SEVERITY,true)||!in_array($in['targetSeverity'],self::SEVERITY,true)||$in['expectedSeverity']===$in['targetSeverity']))throw new InvalidArgumentException('Invalid severity');
        if($op==='assign'&&!self::id($in['analystId']))throw new InvalidArgumentException('Invalid analyst');
        if($op==='end'&&!self::id($in['assignmentId']))throw new InvalidArgumentException('Invalid assignment');
        return ['operation'=>$op,'arguments'=>$args,'requestId'=>$requestId];
    }
}
/** No retry, no client-selected kernel, no outer transaction around the existing kernels. */
final class Gateway {
    public function __construct(private readonly Closure $open, #[\SensitiveParameter] private readonly array $keys,private readonly string $activeKey,private readonly string $uuid){}
    private function connection():PDO {
        $p=($this->open)();if(!$p instanceof PDO||$p->inTransaction()||$p->getAttribute(PDO::ATTR_DRIVER_NAME)!=='mysql'||$p->getAttribute(PDO::ATTR_ERRMODE)!==PDO::ERRMODE_EXCEPTION||$p->getAttribute(PDO::ATTR_PERSISTENT)||$p->getAttribute(PDO::ATTR_EMULATE_PREPARES))throw new RuntimeException('Dedicated connection required');
        $q=$p->query('SELECT DATABASE() AS db,CURRENT_USER() AS acct,@@server_uuid AS uuid,@@GLOBAL.require_secure_transport AS tls,@@SESSION.foreign_key_checks AS fk');$r=$q->fetch(PDO::FETCH_ASSOC);$q->closeCursor();
        $q=$p->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");$ssl=$q->fetch(PDO::FETCH_NUM);$q->closeCursor();
        if(!$r||$r['db']!=='cybershield_composed_lab_03d'||$r['acct']!=='cs_note_web_05b@localhost'||$r['uuid']!==$this->uuid||(int)$r['tls']!==1||(int)$r['fk']!==1||empty($ssl[1]))throw new RuntimeException('Connection identity mismatch');
        $p->exec("SET SESSION time_zone='+00:00'");$p->exec('SET SESSION innodb_lock_wait_timeout=3');$p->exec('SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED');return $p;
    }
    public function execute(array $session,?array $serverAccount,int $now,array $input):array {
        $identity=Identity::resolve($session,$serverAccount,$now);$command=Command::parse($input,$identity['role']);
        if($command['operation']!=='note')throw new RuntimeException('Only durable note writes are enabled');
        $principal=new PrincipalSnapshot(new UserId($identity['id']),RoleCode::from($identity['role']));
        $p=$this->connection();
        return (new LedgerNoteService($p,$this->keys,$this->activeKey))->append($principal,$command['requestId'],$command['arguments']);
    }
}
