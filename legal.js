/* =====================================================================
   legal.js – Gizlilik Politikası, Güvenlik Politikası, KVKK Aydınlatma,
   security.txt, hesap silme ve veri dışa aktarma uçları.

   Marka adı koda gömülü DEĞİL: Render > Environment'a APP_NAME yaz,
   isim değişince sadece onu güncellemen yeterli.

   Ortam değişkenleri (hepsi isteğe bağlı):
     APP_NAME         görünen ad            (varsayılan: "cool Topluluk")
     CONTACT_EMAIL    iletişim / KVKK e-postası (varsayılan: OWNER_EMAIL)
     CONTROLLER_NAME  veri sorumlusunun adı-soyadı veya unvanı
     POLICY_DATE      "Son güncelleme" tarihi
   ===================================================================== */
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

module.exports = function mountLegal(app, ctx) {
  const { db, io, getServers, userByToken, bcrypt, save, isOwner, limiter, purgeUser } = ctx;
  const NAME = esc(process.env.APP_NAME || 'cool Topluluk');
  const MAIL = esc(process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || 'iletisim@example.com');
  const WHO = esc(process.env.CONTROLLER_NAME || '[Ad Soyad / Unvan]');
  const DATE = esc(process.env.POLICY_DATE || '3 Aralık 2026');

  const page = (title, body) => `<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} – ${NAME}</title>
<meta name="robots" content="index,follow">
<style>
:root{--bg:#1e1f22;--card:#2b2d31;--text:#e3e5e8;--mute:#9aa0a6;--accent:#8c96ff;--line:#3b3d44}
@media (prefers-color-scheme:light){:root{--bg:#f2f3f5;--card:#fff;--text:#1f2023;--mute:#5c6168;--accent:#4752c4;--line:#dcdde1}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:780px;margin:0 auto;padding:28px 18px 60px}
.card{background:var(--card);border-radius:14px;padding:26px 24px;border:1px solid var(--line)}
h1{margin:.2em 0 .1em;font-size:1.8rem}
h2{margin:1.8em 0 .4em;font-size:1.15rem;color:var(--accent)}
p,li{color:var(--text)} .mute{color:var(--mute);font-size:.9rem}
ul{padding-left:1.2em} li{margin:.25em 0}
a{color:var(--accent)}
table{width:100%;border-collapse:collapse;margin:.6em 0;font-size:.93rem;display:block;overflow-x:auto}
th,td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
th{background:rgba(127,127,127,.12)}
nav{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:14px;font-size:.92rem}
footer{margin-top:22px;text-align:center;color:var(--mute);font-size:.85rem}
</style></head><body><main>
<nav><a href="/">← ${NAME}</a><a href="/gizlilik">Gizlilik Politikası</a><a href="/guvenlik">Güvenlik Politikası</a></nav>
<div class="card">${body}</div>
<footer>© ${new Date().getFullYear()} ${NAME}</footer>
</main></body></html>`;

  /* ---------------- GİZLİLİK POLİTİKASI + KVKK AYDINLATMA ---------------- */
  const PRIVACY = page('Gizlilik Politikası', `
<h1>Gizlilik Politikası</h1>
<p class="mute">Son güncelleme: ${DATE}</p>
<p>Bu metin, <b>${NAME}</b> hizmetini kullanırken hangi kişisel verilerin işlendiğini, neden işlendiğini ve haklarınızı açıklar. Aynı zamanda 6698 sayılı Kişisel Verilerin Korunması Kanunu (KVKK) kapsamındaki aydınlatma metnidir.</p>

<h2>1. Veri sorumlusu</h2>
<p>Veri sorumlusu: <b>${WHO}</b><br>İletişim: <a href="mailto:${MAIL}">${MAIL}</a></p>

<h2>2. Hangi verileri işliyoruz?</h2>
<table>
<tr><th>Veri</th><th>Ne için</th><th>Not</th></tr>
<tr><td>E-posta adresi</td><td>Hesap oluşturma, doğrulama kodu, şifre sıfırlama</td><td>Diğer kullanıcılara gösterilmez</td></tr>
<tr><td>Kullanıcı adı</td><td>Hesabın kimliği</td><td>Herkese açıktır</td></tr>
<tr><td>Şifre</td><td>Giriş</td><td>Düz metin saklanmaz; yalnızca bcrypt ile tek yönlü özet (hash) tutulur</td></tr>
<tr><td>Profil bilgileri (biyografi, durum, oynanan oyun, profil/banner/duvar kâğıdı görseli)</td><td>Profilini göstermek</td><td>Sen doldurursan; herkese açıktır</td></tr>
<tr><td>Mesajlar (metin, gönderen, saat)</td><td>Sohbet hizmeti</td><td>Kanal başına en son 60 mesaj tutulur, eskileri otomatik silinir</td></tr>
<tr><td>Oturum belirteci</td><td>Giriş açık kalsın diye</td><td>Sunucuda yalnızca SHA-256 özeti saklanır</td></tr>
<tr><td>Yasaklama kayıtları</td><td>Sunucu moderasyonu</td><td>Sunucu ve kullanıcı numarası</td></tr>
<tr><td>IP adresi</td><td>Hız sınırı, kötüye kullanım önleme, robot doğrulama</td><td>Uygulama veritabanında saklanmaz; barındırma sağlayıcısının günlüklerinde geçici olarak bulunabilir</td></tr>
</table>
<p>Sesli sohbet ve ekran paylaşımı <b>kaydedilmez</b> ve sunucumuzda saklanmaz (bkz. 4).</p>

<h2>3. Hukuki sebepler</h2>
<ul>
<li>Hizmeti sunmak ve hesabı yönetmek (sözleşmenin kurulması ve ifası – KVKK m.5/2-c),</li>
<li>Güvenliği sağlamak, spam ve kötüye kullanımı önlemek (meşru menfaat – m.5/2-f),</li>
<li>Yasal yükümlülüklerin yerine getirilmesi (m.5/2-ç).</li>
</ul>

<h2>4. Sesli sohbet ve ekran paylaşımı</h2>
<p>Ses ve görüntü, kullanıcılar arasında doğrudan (eşler arası, WebRTC) iletilir; sunucumuz yalnızca bağlantıyı kurmak için gereken sinyalleşme verisini aktarır. Eşler arası bağlantıda <b>aynı ses kanalındaki diğer kullanıcılar IP adresinizi görebilir</b>. Bu, tarayıcıların WebRTC teknolojisinin doğal bir sonucudur. Bağlantı kurulumu için Google’ın herkese açık STUN sunucuları (stun.l.google.com) kullanılır; bu sunucular IP adresinizi görür.</p>

<h2>5. Üçüncü taraf hizmetler</h2>
<table>
<tr><th>Hizmet</th><th>Amaç</th><th>Paylaşılan veri</th></tr>
<tr><td>Cloudflare Turnstile</td><td>Robot doğrulaması</td><td>IP adresi, tarayıcı bilgileri</td></tr>
<tr><td>Brevo</td><td>Doğrulama e-postası gönderimi</td><td>E-posta adresi, doğrulama kodu</td></tr>
<tr><td>Render</td><td>Barındırma</td><td>Tüm hizmet verileri ve bağlantı günlükleri</td></tr>
<tr><td>Upstash (Redis)</td><td>Kalıcı veri depolama (etkinse)</td><td>Hesap ve sunucu verileri</td></tr>
<tr><td>Google STUN</td><td>Sesli bağlantı kurulumu</td><td>IP adresi</td></tr>
<tr><td>Tailwind CDN</td><td>Arayüz stilleri</td><td>IP adresi, tarayıcı bilgileri</td></tr>
</table>
<p>Bu hizmetlerin bir kısmı yurt dışında bulunduğundan verileriniz yurt dışına aktarılabilir. Verilerinizi reklam amacıyla satmayız veya paylaşmayız.</p>

<h2>6. Saklama süreleri</h2>
<ul>
<li>Hesap verileri: hesabınız silinene kadar.</li>
<li>Mesajlar: kanal başına son 60 mesaj; hesabınızı silerseniz mesajlarınız da silinir.</li>
<li>Oturumlar: “Beni hatırla” seçiliyse en fazla 180 gün, seçili değilse en fazla 1 gün.</li>
<li>Doğrulama kodları: 10 dakika.</li>
</ul>

<h2>7. Çerez ve yerel depolama</h2>
<p>Çerez kullanmıyoruz. Tarayıcınızın yerel depolamasında yalnızca şunlar tutulur: oturum belirteci, dil, mikrofon ve hoparlör tercihi ve katıldığınız sunucuların listesi. Çıkış yaptığınızda oturum belirteci silinir.</p>

<h2>8. Haklarınız (KVKK m.11)</h2>
<p>Verilerinizin işlenip işlenmediğini öğrenme, bilgi talep etme, düzeltme, silme/yok etme, aktarıldığı üçüncü kişileri öğrenme ve zarara uğramanız hâlinde tazminat talep etme haklarına sahipsiniz.</p>
<ul>
<li><b>Verilerini indir:</b> hesabına ait verileri JSON olarak dışa aktarabilirsin.</li>
<li><b>Hesabını sil:</b> hesabın, oturumların ve mesajların kalıcı olarak silinir.</li>
<li>Diğer talepler için <a href="mailto:${MAIL}">${MAIL}</a> adresine yazabilirsiniz; en geç 30 gün içinde yanıtlarız.</li>
</ul>
<p>Yanıtımızdan memnun kalmazsanız Kişisel Verileri Koruma Kurulu’na şikâyette bulunabilirsiniz.</p>

<h2>9. Yaş sınırı</h2>
<p>Hizmet 13 yaşından küçükler için tasarlanmamıştır. 13 yaşından küçük birine ait hesap fark edersek hesabı sileriz.</p>

<h2>10. Değişiklikler</h2>
<p>Bu politikayı güncelleyebiliriz. Önemli değişiklikleri hizmet içinden duyururuz; güncel sürüm her zaman bu sayfadadır.</p>
`);

  /* ---------------- GÜVENLİK POLİTİKASI ---------------- */
  const SECURITY = page('Güvenlik Politikası', `
<h1>Güvenlik Politikası</h1>
<p class="mute">Son güncelleme: ${DATE}</p>
<p>${NAME} güvenliğini ciddiye alır. Aşağıda aldığımız önlemleri ve sınırlarımızı dürüstçe anlatıyoruz.</p>

<h2>1. Aldığımız önlemler</h2>
<ul>
<li><b>Şifreler:</b> bcrypt ile tek yönlü özetlenir; kimse, biz dahil, şifrenizi okuyamaz.</li>
<li><b>Oturumlar:</b> rastgele üretilmiş uzun belirteçler kullanılır; sunucuda yalnızca özeti saklanır. Şifre sıfırlandığında tüm oturumlar kapatılır.</li>
<li><b>Hesap koruma:</b> e-posta doğrulaması, robot testi (Cloudflare Turnstile), yanlış kod deneme sınırı ve giriş denemelerinde hız sınırı.</li>
<li><b>Bağlantı güvenliği:</b> trafik HTTPS/WSS üzerinden şifreli iletilir; sesli ve görüntülü bağlantılar WebRTC’nin DTLS-SRTP şifrelemesini kullanır.</li>
<li><b>Tarayıcı korumaları:</b> içerik güvenlik politikası (CSP), clickjacking koruması ve diğer güvenlik başlıkları; yalnızca kendi sitemizden gelen gerçek zamanlı bağlantılara izin verilir.</li>
<li><b>Kötüye kullanım önleme:</b> mesaj, profil ve sunucu işlemlerinde hız sınırları; yüklenen görsellerde tür ve boyut denetimi.</li>
<li><b>Moderasyon:</b> sunucu yöneticileri kullanıcıları susturabilir, atabilir ve yasaklayabilir.</li>
</ul>

<h2>2. Sınırlar</h2>
<ul>
<li>Mesajlar <b>uçtan uca şifreli değildir</b>; hizmetin işleyebilmesi için sunucuda saklanır. Çok hassas bilgileri (şifre, kimlik, banka bilgisi) mesajla paylaşmayın.</li>
<li>Sesli sohbette aynı kanaldaki kullanıcılar IP adresinizi görebilir (eşler arası bağlantı).</li>
<li>Hizmetin yöneticisi, kayıtlı üyelerin kullanıcı adı, e-posta adresi ve kayıt tarihini görebilir. Bu bilgiler yalnızca hizmeti işletmek ve kötüye kullanımı önlemek için kullanılır.</li>
<li>Hiçbir sistem %100 güvenli değildir; riski azaltırız, sıfırlayamayız.</li>
</ul>

<h2>3. Sizin için öneriler</h2>
<ul>
<li>Başka yerlerde kullanmadığınız, uzun ve benzersiz bir şifre seçin.</li>
<li>Ortak bilgisayarlarda “Beni hatırla” seçeneğini işaretlemeyin ve işiniz bitince çıkış yapın.</li>
<li>Doğrulama kodunuzu kimseyle paylaşmayın; biz asla kodunuzu istemeyiz.</li>
<li>Tanımadığınız bağlantılara tıklamayın.</li>
</ul>

<h2>4. Güvenlik açığı bildirimi</h2>
<p>Bir güvenlik açığı bulduysanız lütfen <a href="mailto:${MAIL}">${MAIL}</a> adresine yazın. Açığı düzeltene kadar kamuya açıklamamanızı, başka kullanıcıların verilerine erişmemenizi ve hizmeti aksatmamanızı rica ederiz. İyi niyetli bildirimlerde hukuki yola başvurmayız; en kısa sürede geri dönmeye çalışırız. Standart iletişim bilgisi: <a href="/.well-known/security.txt">/.well-known/security.txt</a></p>

<h2>5. Veri ihlali durumunda</h2>
<p>Kişisel verilerinizi etkileyen bir ihlal tespit edersek, ilgili kişileri ve Kişisel Verileri Koruma Kurulu’nu mevzuatta öngörülen süre içinde (Kurul kararına göre en geç 72 saat) bilgilendiririz.</p>
`);

  app.get('/gizlilik', (q, r) => r.type('html').send(PRIVACY));
  app.get('/guvenlik', (q, r) => r.type('html').send(SECURITY));
  app.get('/.well-known/security.txt', (q, r) => {
    const exp = new Date(Date.now() + 365 * 864e5).toISOString();
    r.type('text/plain').send(`Contact: mailto:${process.env.CONTACT_EMAIL || process.env.OWNER_EMAIL || ''}\nExpires: ${exp}\nPreferred-Languages: tr, en\nCanonical: https://${q.headers.host}/.well-known/security.txt\nPolicy: https://${q.headers.host}/guvenlik\n`);
  });

  /* ---------------- HESAP SİLME (KVKK m.11 – silme hakkı) ---------------- */
  app.post('/api/delete-account', limiter, async (q, r) => {
    try {
      const u = userByToken(q.body.token);
      if (!u) return r.status(401).json({ error: 'oturum yok' });
      if (isOwner(u)) return r.status(403).json({ error: 'Sahip hesabı buradan silinemez.' });
      if (!(await bcrypt.compare(String(q.body.password || '').slice(0, 72), u.pass))) return r.status(401).json({ error: 'Şifre hatalı.' });
      const id = u.id;
      for (const k in db.sessions) if (db.sessions[k].uid === id) delete db.sessions[k];
      if (db.bans) for (const k in db.bans) if (k.endsWith(':' + id)) delete db.bans[k];
      const servers = getServers();
      for (const sid in servers) {
        const s = servers[sid];
        for (const cid in s.messages) s.messages[cid] = s.messages[cid].filter(m => m.uid !== id);
        if (s.ownerId === id) s.ownerId = null;
      }
      for (const [, sock] of io.sockets.sockets) if (sock.uid === id) sock.disconnect(true);
      delete db.users[id];
      save();
      if (purgeUser) purgeUser(id);
      r.json({ ok: true });
    } catch (e) { r.status(500).json({ error: 'Sunucu hatası.' }); }
  });

  /* ---------------- VERİLERİ DIŞA AKTAR (KVKK m.11 – bilgi talep hakkı) ---------------- */
  app.post('/api/export-data', limiter, (q, r) => {
    const u = userByToken(q.body.token);
    if (!u) return r.status(401).json({ error: 'oturum yok' });
    const { pass, avatar, banner, wall, ...profile } = u;
    const messages = [], servers = getServers();
    for (const sid in servers) {
      const s = servers[sid];
      for (const ch of s.channels) {
        if (ch.type !== 'text') continue;
        for (const m of (s.messages[ch.id] || [])) if (m.uid === u.id) messages.push({ sunucu: s.name, kanal: ch.name, saat: m.time, metin: m.text });
      }
    }
    r.set('Content-Disposition', 'attachment; filename="verilerim.json"');
    r.json({
      hazirlanma: new Date().toISOString(),
      hesap: { ...profile, gorselVar: { avatar: !!avatar, banner: !!banner, duvarKagidi: !!wall } },
      mesajlar: messages
    });
  });
};
