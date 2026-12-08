'use strict';
const assert=require('node:assert/strict'),A=require('./public/analytics.js');let passed=0;
const q=[{id:'201',title:'Endpoint review',status:'OPEN',severity:'HIGH',assignments:[{id:'301',analystId:'102'}],notes:[{content:'not exported'}]},{id:'202',title:'Email review',status:'CLOSED',severity:'CRITICAL',assignments:[{id:'302',analystId:'103'}]},{id:'203',title:'Network review',status:'TRIAGED',severity:'LOW',assignments:[]},{id:'204',title:'Sign-in review',status:'INVESTIGATING',severity:'MEDIUM',assignments:[{id:'304',analystId:'102'},{id:'305',analystId:'102'}]}];
function test(n,f){f();passed++;console.log('[PASS] '+n);}
test('total and active counts',()=>{const s=A.summary(q);assert.equal(s.total,4);assert.equal(s.active,3);assert.equal(s.closed,1);});
test('active high excludes closed',()=>assert.equal(A.summary(q).activeHigh,1));
test('unassigned active',()=>assert.equal(A.summary(q).unassigned,1));
test('workload deduplicates analyst within case',()=>assert.deepEqual(A.summary(q).workload,[{id:'102',count:2}]));
test('status and severity totals',()=>{const s=A.summary(q);assert.equal(Object.values(s.status).reduce((a,b)=>a+b),4);assert.equal(Object.values(s.severity).reduce((a,b)=>a+b),4);});
test('combined filters',()=>assert.deepEqual(A.filter(q,{status:'TRIAGED',severity:'LOW'}).map(x=>x.id),['203']));
test('search case title and ID',()=>{assert.equal(A.filter(q,{search:' ENDPOINT '})[0].id,'201');assert.equal(A.filter(q,{search:'204'})[0].id,'204');});
test('active unassigned filter',()=>assert.deepEqual(A.filter(q,{unassigned:true}).map(x=>x.id),['203']));
test('severity ordering',()=>assert.deepEqual(A.filter(q,{sort:'severity'}).map(x=>x.id),['202','201','204','203']));
test('empty queue',()=>{assert.equal(A.summary([]).total,0);assert.deepEqual(A.filter([]),[]);});
test('invalid data rejected',()=>{assert.throws(()=>A.summary([...q,q[0]]));assert.throws(()=>A.summary([{...q[0],severity:'UNKNOWN'}]));});
test('report excludes identifiers titles notes and assignments',()=>{const s=JSON.stringify(A.report(q));for(const x of ['201','Endpoint','not exported','analystId','workload'])assert.ok(!s.includes(x));});
console.log('ANALYTICS TESTS '+passed+'/12');
