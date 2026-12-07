import { createClient } from 'npm:@supabase/supabase-js@2';
const origin='https://chrisogle210.github.io';
const redirect=origin+'/ucc-app-v2/admin.html?invite=1';
const cors={'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':'authorization, x-client-info, apikey, content-type','Access-Control-Allow-Methods':'POST, OPTIONS','Vary':'Origin','Cache-Control':'no-store'};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{...cors,'Content-Type':'application/json'}});
const roles=['viewer','contributor','editor','publisher','ministry_admin','administrator'];
const scopes=['All ministries','Faith stories','Outreach','Food pantry','Global missions','Church life','Outdoors ministry','Worship','Youth ministry',"Children's ministry",'Prayer ministry',"Men's ministry","Women's ministry"];
Deno.serve(async req=>{
 if(req.headers.get('Origin') && req.headers.get('Origin')!==origin) return reply({error:'Origin not allowed'},403);
 if(req.method==='OPTIONS') return new Response(null,{status:204,headers:cors});
 if(req.method!=='POST') return reply({error:'Method not allowed'},405);
 try {
  const url=Deno.env.get('SUPABASE_URL')!;
  const anon=Deno.env.get('SUPABASE_ANON_KEY')!;
  const secret=Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  if(!url||!anon||!secret) return reply({error:'Server configuration missing'},500);
  const auth=req.headers.get('Authorization')||'';
  if(!auth.startsWith('Bearer ')) return reply({error:'Sign in first'},401);
  const opts={auth:{persistSession:false,autoRefreshToken:false}};
  const caller=createClient(url,anon,{...opts,global:{headers:{Authorization:auth}}});
  const {data:{user},error:authError}=await caller.auth.getUser(auth.slice(7));
  if(authError||!user) return reply({error:'Invalid session'},401);
  const {data:p,error:pe}=await caller.from('ucc_users').select('role,ministry,active').eq('id',user.id).single();
  if(pe||!p?.active||p.ministry!=='All ministries'||!['administrator','super_admin'].includes(p.role)) return reply({error:'Access denied'},403);
  const b=await req.json();
  if(b.action==='reset-password'||b.action==='reset-email') {
   // Only existing, active, assigned staff; protect peers and higher roles.
   if(typeof b.target_id!=='string'||! /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(b.target_id)||b.target_id===user.id) return reply({error:'Invalid target; use Change my password for your own account'},400);
   const service=createClient(url,secret,opts);
   const {data:target,error:te}=await service.from('ucc_users').select('role,active').eq('id',b.target_id).single();
   if(te||!target?.active||!roles.includes(target.role)||(target.role==='administrator'&&p.role!=='super_admin')) return reply({error:'Target account is protected or inactive'},403);
   const {data:account,error:ae}=await service.auth.admin.getUserById(b.target_id);
   if(ae||!account.user?.email) return reply({error:'Account not found'},404);
   if(b.action==='reset-password'&&(typeof b.password!=='string'||b.password.length<16||new TextEncoder().encode(b.password).length>72)) return reply({error:'Password must be at least 16 characters and at most 72 bytes'},400);
   // Record intent before the privileged operation; never log credentials.
   const {error:logError}=await service.from('ucc_user_audit').insert({actor:user.id,target:b.target_id,action:b.action+' requested',details:{}});
   if(logError)return reply({error:'Audit unavailable; no change made'},500);
   const result=b.action==='reset-password'?await service.auth.admin.updateUserById(b.target_id,{password:b.password}):await createClient(url,anon,opts).auth.resetPasswordForEmail(account.user.email,{redirectTo:origin+'/ucc-app-v2/admin.html'});
   const {error:auditError}=await service.from('ucc_user_audit').insert({actor:user.id,target:b.target_id,action:b.action+(result.error?' failed':' completed'),details:{}});
   if(result.error)return reply({error:'Password operation failed. Check authentication settings and email limits.'},400);
   return reply({ok:true,auditWarning:!!auditError});
  }
  const name=typeof b.name==='string'?b.name.trim():'';
  const email=typeof b.email==='string'?b.email.trim().toLowerCase():'';
  const {role,scope,mode}=b;
  if(!name||name.length>150||email.length>254||!/^\S+@\S+\.\S+$/.test(email)||!roles.includes(role)||!scopes.includes(scope)||!['manual','invite'].includes(mode)||(role==='administrator'&&(p.role!=='super_admin'||scope!=='All ministries'))||(role==='ministry_admin'&&scope==='All ministries')) return reply({error:'Invalid account details or role'},400);
  if(mode==='manual'&&(typeof b.password!=='string'||b.password.length<16||b.password.length>72||new TextEncoder().encode(b.password).length>72)) return reply({error:'Password must be 16–72 bytes'},400);
  const admin=createClient(url,secret,opts);
  const result=mode==='invite'?await admin.auth.admin.inviteUserByEmail(email,{redirectTo:redirect}):await admin.auth.admin.createUser({email,password:b.password,email_confirm:true});
  if(result.error||!result.data.user) return reply({error:result.error?.message||'Account not created'},400);
  const id=result.data.user.id;
  // Existing SQL RPC rechecks actor privileges and logs the assignment.
  const {error}=await caller.rpc('ucc_set_staff',{target_id:id,staff_name:name,staff_role:role,staff_ministry:scope,staff_active:true});
  if(error){const rollback=await admin.auth.admin.deleteUser(id);return reply({error:rollback.error?'Account created without permissions; contact system admin to remove or assign it.':'Account setup failed; new account removed. '+error.message},400);}
  return reply({ok:true,mode});
 }catch{return reply({error:'Unable to complete request'},500)}
});
