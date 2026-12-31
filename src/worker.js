const enc = new TextEncoder();

const json = (data, status=200, headers={}) =>
 new Response(JSON.stringify(data), {
  status,
  headers: {
   "Content-Type":"application/json; charset=utf-8",
   "Cache-Control":"no-store",
   ...headers
  }
 });

const b64 = bytes =>
 btoa(String.fromCharCode(...new Uint8Array(bytes)));

const unb64 = s =>
 Uint8Array.from(atob(s), c=>c.charCodeAt(0));

async function sign(payload, secret) {
 const key = await crypto.subtle.importKey(
  "raw",
  enc.encode(secret),
  {name:"HMAC",hash:"SHA-256"},
  false,
  ["sign"]
 );

 return b64(
  await crypto.subtle.sign("HMAC",key,enc.encode(payload))
 )
 .replace(/\+/g,"-")
 .replace(/\//g,"_")
 .replace(/=+$/,"");
}

async function validSession(req,env) {
 const cookie = req.headers.get("Cookie") || "";
 const m = cookie.match(/jx_session=([^;]+)/);

 if(!m || !env.SESSION_SECRET) return false;

 const [p,s] = m[1].split(".");
 if(!p || !s) return false;

 const expected = await sign(p,env.SESSION_SECRET);
 if(s !== expected) return false;

 try {
  const data = JSON.parse(
   new TextDecoder().decode(
    unb64(p.replace(/-/g,"+").replace(/_/g,"/"))
   )
  );

  return data.exp > Date.now();
 } catch {
  return false;
 }
}

function cookie(value,maxAge) {
 return `jx_session=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function config(env) {
 return {
  owner:env.GITHUB_OWNER,
  repo:env.GITHUB_REPO,
  branch:env.GITHUB_BRANCH || "main",
  dir:env.DATA_PATH || "data"
 };
}

async function gh(env,path,options={}) {
 if(!env.GITHUB_TOKEN) {
  throw new Error("GitHub token belum dipasang sebagai secret.");
 }

 const c = config(env);

 const url =
  `https://api.github.com/repos/${c.owner}/${c.repo}/contents/${path}`;

 const r = await fetch(url,{
  ...options,
  headers:{
   "Authorization":`Bearer ${env.GITHUB_TOKEN}`,
   "Accept":"application/vnd.github+json",
   "X-GitHub-Api-Version":"2022-11-28",
   "User-Agent":"JINXU-DIGITAL",
   ...(options.headers || {})
  }
 });

 const d = await r.json().catch(()=>({}));

 if(!r.ok) {
  throw new Error(d.message || `GitHub API error ${r.status}`);
 }

 return d;
}

async function readFile(env,path,fallback) {
 try {
  const d = await gh(env,path);

  return JSON.parse(
   new TextDecoder().decode(
    unb64(d.content.replace(/\n/g,""))
   )
  );
 } catch(e) {
  if(e.message.includes("Not Found")) return fallback;
  throw e;
 }
}

async function writeFile(env,path,content,message) {
 let sha;

 try {
  sha = (await gh(env,path)).sha;
 } catch(e) {
  if(!e.message.includes("Not Found")) throw e;
 }

 const c = config(env);

 const body = {
  message,
  content:b64(enc.encode(JSON.stringify(content,null,2))),
  branch:c.branch,
  ...(sha ? {sha} : {})
 };

 await gh(env,path,{
  method:"PUT",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify(body)
 });
}

async function readTextFile(env,path) {
 try {
  const d = await gh(env,path);
  return {sha:d.sha};
 } catch(e) {
  if(e.message.includes("Not Found")) return {};
  throw e;
 }
}

function safeName(s) {
 return String(s || "image")
  .normalize("NFKD")
  .replace(/[^a-zA-Z0-9._-]/g,"-")
  .slice(-70) || "image";
}

async function handleApi(req,env,url) {
 const path = url.pathname;

 // DATA TOKO PUBLIK
 if(req.method==="GET" && path==="/api/public-data") {
  const [products,settings] = await Promise.all([
   readFile(env,`${config(env).dir}/products.json`,[]),
   readFile(env,`${config(env).dir}/settings.json`,{})
  ]);

  return json({
   products:products.filter(p=>p.published!==false),
   settings
  });
 }

 // LOGIN ADMIN
 if(req.method==="POST" && path==="/api/admin/login") {
  const body = await req.json();

  if(!env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
   return json({
    error:"Konfigurasi ADMIN_PASSWORD atau SESSION_SECRET belum dipasang."
   },503);
  }

  if(body.password !== env.ADMIN_PASSWORD) {
   return json({error:"Password admin salah."},401);
  }

  const p = b64(
   enc.encode(JSON.stringify({
    exp:Date.now()+8*60*60*1000
   }))
  )
  .replace(/\+/g,"-")
  .replace(/\//g,"_")
  .replace(/=+$/,"");

  const token = p+"."+await sign(p,env.SESSION_SECRET);

  return new Response(
   JSON.stringify({ok:true}),
   {
    status:200,
    headers:{
     "Content-Type":"application/json",
     "Set-Cookie":cookie(token,28800),
     "Cache-Control":"no-store"
    }
   }
  );
 }

 // CEK SESSION ADMIN
 if(
  path.startsWith("/api/admin/") &&
  !(await validSession(req,env))
 ) {
  return json({
   error:"Sesi admin berakhir. Silakan login kembali."
  },401);
 }

 // LOGOUT
 if(req.method==="POST" && path==="/api/admin/logout") {
  return json(
   {ok:true},
   200,
   {"Set-Cookie":cookie("",0)}
  );
 }

 // DATA ADMIN
 if(req.method==="GET" && path==="/api/admin/data") {
  const [products,settings] = await Promise.all([
   readFile(env,`${config(env).dir}/products.json`,[]),
   readFile(env,`${config(env).dir}/settings.json`,{})
  ]);

  return json({products,settings});
 }

 // SIMPAN PRODUK
 if(req.method==="PUT" && path==="/api/admin/products") {
  const body = await req.json();

  if(!Array.isArray(body.products)) {
   return json({error:"Format produk tidak valid."},400);
  }

  await writeFile(
   env,
   `${config(env).dir}/products.json`,
   body.products,
   "Update JINXU product catalog"
  );

  return json({ok:true});
 }

 // SIMPAN PENGATURAN
 if(req.method==="PUT" && path==="/api/admin/settings") {
  const body = await req.json();

  if(!body.settings || typeof body.settings!=="object") {
   return json({error:"Pengaturan tidak valid."},400);
  }

  await writeFile(
   env,
   `${config(env).dir}/settings.json`,
   body.settings,
   "Update JINXU store settings"
  );

  return json({ok:true});
 }

 // UPLOAD FOTO PRODUK
 if(req.method==="POST" && path==="/api/admin/upload") {
  let filenameInput = "product";
  let mime = "";
  let bytes;

  const contentType =
   (req.headers.get("Content-Type") || "").toLowerCase();

  // METODE BARU: FORM DATA DARI HP
  if(contentType.includes("multipart/form-data")) {
   const form = await req.formData();
   const file = form.get("file");

   if(!file || typeof file.arrayBuffer!=="function") {
    return json({
     error:"File foto tidak ditemukan. Pilih ulang foto dari perangkat."
    },400);
   }

   filenameInput = file.name || "product";
   mime = (file.type || "").toLowerCase();

   if(!["image/jpeg","image/png","image/webp"].includes(mime)) {
    return json({
     error:"Format foto harus JPG, PNG, atau WebP."
    },400);
   }

   if(file.size > 1.5*1024*1024) {
    return json({
     error:"Ukuran foto melebihi 1.5 MB."
    },413);
   }

   bytes = new Uint8Array(await file.arrayBuffer());

  } else {
   // TETAP MENDUKUNG METODE BASE64 LAMA
   const body = await req.json();

   filenameInput = body.filename || "product";

   const match = String(body.data || "").match(
    /^data:(image\/(?:png|jpeg|webp));base64,([\s\S]+)$/
   );

   if(!match) {
    return json({error:"File gambar tidak valid."},400);
   }

   mime = match[1];

   if(match[2].length > 2.2e6) {
    return json({error:"Ukuran foto terlalu besar."},413);
   }

   bytes = unb64(match[2]);
  }

  // KONVERSI FOTO KE BASE64 UNTUK GITHUB
  let binary = "";

  for(let i=0;i<bytes.length;i+=0x8000) {
   binary += String.fromCharCode(
    ...bytes.subarray(i,i+0x8000)
   );
  }

  const content = btoa(binary);

  const ext =
   mime==="image/jpeg" ? "jpg" : mime.split("/")[1];

  const filename =
   Date.now()+"-"+safeName(filenameInput)+"."+ext;

  const c = config(env);

  const imagePath =
   `public/assets/products/${filename}`;

  let sha;

  try {
   sha = (await readTextFile(env,imagePath)).sha;
  } catch(e) {
   throw e;
  }

  const payload = {
   message:"Add JINXU product image",
   content,
   branch:c.branch,
   ...(sha ? {sha} : {})
  };

  await gh(env,imagePath,{
   method:"PUT",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify(payload)
  });

  return json({
   ok:true,
   url:`/assets/products/${filename}`
  });
 }

 return json({error:"Endpoint tidak ditemukan."},404);
}

export default {
 async fetch(req,env) {
  const url = new URL(req.url);

  // HALAMAN ADMIN RAHASIA
  if(url.pathname==="/panel-rahasia") {
   const privateUrl = new URL(req.url);
   privateUrl.pathname="/jx-control-8f3a91c2.html";

   return env.ASSETS.fetch(
    new Request(privateUrl,req)
   );
  }

  // BLOKIR AKSES LANGSUNG FILE ADMIN
  if(url.pathname==="/jx-control-8f3a91c2.html") {
   return new Response("Not found",{status:404});
  }

  // API
  if(url.pathname.startsWith("/api/")) {
   try {
    return await handleApi(req,env,url);
   } catch(e) {
    return json({
     error:e.message || "Server error"
    },500);
   }
  }

  return env.ASSETS.fetch(req);
 }
};
