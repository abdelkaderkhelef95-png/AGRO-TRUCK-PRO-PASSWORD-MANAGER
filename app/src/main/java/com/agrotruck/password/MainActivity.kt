package com.agrotruck.password

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.widget.*
import android.content.Intent
import java.io.OutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import org.json.JSONArray
import org.json.JSONObject
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class VaultItem(
    val id: String,
    val service: String,
    val username: String,
    val password: String,
    val notes: String
)

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("agro_password_v2", MODE_PRIVATE) }
    private val entries = mutableListOf<VaultItem>()
    private val audit = mutableListOf<String>()
    private val green = Color.rgb(21, 91, 67)
    private val pale = Color.rgb(239, 247, 242)
    private val red = Color.rgb(174, 47, 43)
    private val keyAlias = "agro_truck_password_vault_key"
    private var unlocked = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        loadAudit()
        if (!prefs.contains("master_hash")) renderSetup() else renderLogin()
    }

    // Master password: PBKDF2-HMAC-SHA256 with a unique random salt.
    private fun hashPassword(password: String, salt: ByteArray): String {
        val spec = PBEKeySpec(password.toCharArray(), salt, 310_000, 256)
        val bytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).encoded
        spec.clearPassword()
        return Base64.encodeToString(bytes, Base64.NO_WRAP)
    }

    private fun saveMaster(password: String) {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        prefs.edit()
            .putString("master_salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString("master_hash", hashPassword(password, salt))
            .putInt("failed_attempts", 0)
            .putLong("locked_until", 0L)
            .apply()
        addAudit("تم إنشاء كلمة المرور الرئيسية")
    }

    private fun verifyMaster(password: String): Boolean {
        val saltText = prefs.getString("master_salt", null) ?: return false
        val salt = Base64.decode(saltText, Base64.NO_WRAP)
        val actual = hashPassword(password, salt)
        val expected = prefs.getString("master_hash", "") ?: ""
        return java.security.MessageDigest.isEqual(
            actual.toByteArray(Charsets.UTF_8), expected.toByteArray(Charsets.UTF_8)
        )
    }

    // AES-GCM encryption backed by Android Keystore. Vault plaintext is never stored in preferences.
    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val cipherText = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val packed = cipher.iv + cipherText
        return Base64.encodeToString(packed, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String {
        val packed = Base64.decode(encoded, Base64.NO_WRAP)
        require(packed.size > 12) { "بيانات الخزنة غير مكتملة" }
        val iv = packed.copyOfRange(0, 12)
        val cipherText = packed.copyOfRange(12, packed.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(cipherText), Charsets.UTF_8)
    }

    private fun saveVault() {
        val array = JSONArray()
        entries.forEach {
            array.put(JSONObject().put("id", it.id).put("service", it.service)
                .put("username", it.username).put("password", it.password).put("notes", it.notes))
        }
        prefs.edit().putString("vault_cipher", encrypt(array.toString())).apply()
    }

    private fun loadVault() {
        entries.clear()
        val encrypted = prefs.getString("vault_cipher", null) ?: return
        val array = JSONArray(decrypt(encrypted))
        for (i in 0 until array.length()) {
            val o = array.getJSONObject(i)
            entries.add(VaultItem(
                o.optString("id"), o.optString("service"), o.optString("username"),
                o.optString("password"), o.optString("notes")
            ))
        }
    }

    private fun renderSetup() {
        val root = page()
        root.addView(header("AGRO TRUCK PRO\nخزنة كلمات المرور"))
        root.addView(note("إنشاء كلمة مرور رئيسية لحماية جميع بيانات الدخول. لا توجد كلمة مرور افتراضية."))
        val first = field(root, "كلمة المرور الرئيسية", true)
        val confirm = field(root, "تأكيد كلمة المرور", true)
        val show = CheckBox(this).apply { text = "إظهار كلمة المرور"; setTextColor(Color.DKGRAY) }
        root.addView(show)
        show.setOnCheckedChangeListener { _, checked ->
            val type = if (checked) 145 else 129
            first.inputType = type
            confirm.inputType = type
        }
        root.addView(action("إنشاء الخزنة", green) {
            val p = first.text.toString()
            if (p.length < 8 || p.length > 64) warn("استخدم 8 أحرف على الأقل، وبحد أقصى 64.")
            else if (p != confirm.text.toString()) warn("كلمتا المرور غير متطابقتين.")
            else {
                saveMaster(p)
                unlocked = true
                renderVault()
            }
        })
        setContentView(root)
    }

    private fun renderLogin() {
        val root = page()
        root.addView(header("AGRO TRUCK PRO\nفتح خزنة كلمات المرور"))
        root.addView(note("أدخل كلمة المرور الرئيسية لعرض كلمات المرور المحفوظة."))
        val pass = field(root, "كلمة المرور الرئيسية", true)
        val show = CheckBox(this).apply { text = "إظهار كلمة المرور"; setTextColor(Color.DKGRAY) }
        root.addView(show)
        show.setOnCheckedChangeListener { _, checked -> pass.inputType = if (checked) 145 else 129 }
        root.addView(action("فتح الخزنة", green) {
            if (isLocked()) return@action
            if (verifyMaster(pass.text.toString())) {
                prefs.edit().putInt("failed_attempts", 0).apply()
                try {
                    loadVault()
                    unlocked = true
                    addAudit("تم فتح الخزنة بنجاح")
                    renderVault()
                } catch (e: Exception) {
                    warn("تعذر فتح الخزنة. قد تكون بياناتها تالفة أو مفتاح التشفير غير متاح.")
                }
            } else {
                val count = prefs.getInt("failed_attempts", 0) + 1
                if (count >= 5) {
                    prefs.edit().putInt("failed_attempts", 0)
                        .putLong("locked_until", System.currentTimeMillis() + 60_000L).apply()
                    addAudit("تم قفل الدخول مؤقتاً بعد محاولات فاشلة")
                    warn("تم إيقاف الدخول لمدة دقيقة بعد خمس محاولات خاطئة.")
                } else {
                    prefs.edit().putInt("failed_attempts", count).apply()
                    addAudit("محاولة فتح خزنة غير ناجحة")
                    warn("كلمة المرور غير صحيحة. المحاولات المتبقية: ${5-count}")
                }
            }
        })
        setContentView(root)
    }

    private fun isLocked(): Boolean {
        val until = prefs.getLong("locked_until", 0L)
        if (System.currentTimeMillis() < until) {
            val seconds = ((until - System.currentTimeMillis()) / 1000L).coerceAtLeast(1)
            warn("الخزنة مقفلة مؤقتاً. حاول بعد $seconds ثانية.")
            return true
        }
        return false
    }

    private fun renderVault() {
        val root = page()
        root.addView(header("AGRO TRUCK PRO\nإدارة كلمات المرور"))
        root.addView(note("تُحفظ بيانات الدخول مشفرة محلياً باستخدام Android Keystore وAES-GCM."))
        root.addView(action("+ إضافة كلمة مرور", green) { editItem(null) })
        root.addView(action("تغيير كلمة المرور الرئيسية", 0xFF456C59.toInt()) { changeMasterDialog() })
        root.addView(action("تصدير Excel", 0xFF24734F.toInt()) { confirmExport("xlsx") })
        root.addView(action("تصدير PDF", 0xFF9D3935.toInt()) { confirmExport("pdf") })
        root.addView(action("سجل العمليات", 0xFF65766B.toInt()) { showAudit() })
        root.addView(action("قفل الخزنة", red) {
            unlocked = false
            entries.clear()
            renderLogin()
        })
        root.addView(section("كلمات المرور المحفوظة (${entries.size})"))
        if (entries.isEmpty()) root.addView(note("لا توجد كلمات مرور بعد. اضغط «إضافة كلمة مرور» للبدء."))
        entries.forEach { item ->
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), dp(12), dp(14), dp(12))
                setBackgroundColor(Color.WHITE)
            }
            val title = TextView(this).apply {
                text = item.service
                textSize = 18f
                setTextColor(green)
                typeface = Typeface.DEFAULT_BOLD
            }
            card.addView(title)
            card.addView(line("اسم المستخدم: ${item.username.ifBlank { "—" }}"))
            val passLine = TextView(this).apply {
                text = "كلمة المرور: ••••••••"
                textSize = 15f
                setTextColor(Color.DKGRAY)
            }
            card.addView(passLine)
            val reveal = CheckBox(this).apply {
                text = "إظهار كلمة المرور"
                setTextColor(Color.DKGRAY)
            }
            reveal.setOnCheckedChangeListener { _, checked ->
                passLine.text = if (checked) "كلمة المرور: ${item.password}" else "كلمة المرور: ••••••••"
            }
            card.addView(reveal)
            if (item.notes.isNotBlank()) card.addView(line("ملاحظات: ${item.notes}"))
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(action("تعديل", green) { editItem(item) }, LinearLayout.LayoutParams(0, dp(48), 1f))
            row.addView(action("حذف", red) { deleteItem(item) }, LinearLayout.LayoutParams(0, dp(48), 1f))
            card.addView(row)
            root.addView(card, match())
            val spacer = View(this)
            root.addView(spacer, LinearLayout.LayoutParams(1, dp(8)))
        }
        setContentView(root)
    }

    private fun editItem(existing: VaultItem?) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), dp(4))
        }
        val service = field(box, "اسم الموقع أو الخدمة", false, existing?.service.orEmpty())
        val username = field(box, "اسم المستخدم أو البريد", false, existing?.username.orEmpty())
        val password = field(box, "كلمة المرور", true, existing?.password.orEmpty())
        val notes = field(box, "ملاحظات (اختياري)", false, existing?.notes.orEmpty())
        val show = CheckBox(this).apply { text = "إظهار كلمة المرور"; setTextColor(Color.DKGRAY) }
        box.addView(show)
        show.setOnCheckedChangeListener { _, checked -> password.inputType = if (checked) 145 else 129 }
        val scroll = ScrollView(this).apply { addView(box) }
        AlertDialog.Builder(this)
            .setTitle(if (existing == null) "إضافة كلمة مرور" else "تعديل كلمة المرور")
            .setView(scroll)
            .setNegativeButton("إلغاء", null)
            .setPositiveButton("حفظ", null)
            .create().also { dialog ->
                dialog.setOnShowListener {
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val s = service.text.toString().trim()
                        val p = password.text.toString()
                        if (s.isBlank()) { warn("أدخل اسم الموقع أو الخدمة."); return@setOnClickListener }
                        if (p.isBlank()) { warn("لا يمكن حفظ كلمة مرور فارغة."); return@setOnClickListener }
                        val item = VaultItem(
                            existing?.id ?: java.util.UUID.randomUUID().toString(),
                            s, username.text.toString().trim(), p, notes.text.toString().trim()
                        )
                        if (existing == null) entries.add(item) else {
                            val index = entries.indexOfFirst { it.id == existing.id }
                            if (index >= 0) entries[index] = item
                        }
                        saveVault()
                        addAudit(if (existing == null) "تمت إضافة بيانات دخول جديدة" else "تم تعديل بيانات دخول")
                        dialog.dismiss()
                        renderVault()
                    }
                }
                dialog.show()
            }
    }

    private fun deleteItem(item: VaultItem) {
        AlertDialog.Builder(this).setTitle("تأكيد الحذف")
            .setMessage("هل تريد حذف بيانات «${item.service}» نهائياً من الخزنة؟")
            .setNegativeButton("إلغاء", null)
            .setPositiveButton("حذف") { _, _ ->
                entries.removeAll { it.id == item.id }
                saveVault()
                addAudit("تم حذف بيانات دخول")
                renderVault()
            }.show()
    }

    private fun changeMasterDialog() {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0) }
        val old = field(box, "كلمة المرور الحالية", true)
        val fresh = field(box, "كلمة المرور الجديدة (8 أحرف على الأقل)", true)
        val confirm = field(box, "تأكيد كلمة المرور الجديدة", true)
        AlertDialog.Builder(this).setTitle("تغيير كلمة المرور الرئيسية").setView(box)
            .setNegativeButton("إلغاء", null)
            .setPositiveButton("حفظ") { _, _ ->
                val p = fresh.text.toString()
                when {
                    !verifyMaster(old.text.toString()) -> warn("كلمة المرور الحالية غير صحيحة.")
                    p.length < 8 || p.length > 64 -> warn("استخدم 8 إلى 64 حرفاً.")
                    p != confirm.text.toString() -> warn("كلمتا المرور غير متطابقتين.")
                    p == old.text.toString() -> warn("اختر كلمة مرور مختلفة.")
                    else -> {
                        saveMaster(p)
                        addAudit("تم تغيير كلمة المرور الرئيسية")
                        toast("تم تغيير كلمة المرور الرئيسية.")
                    }
                }
            }.show()
    }

    private fun confirmExport(type: String) {
        if (entries.isEmpty()) { warn("لا توجد بيانات لتصديرها."); return }
        AlertDialog.Builder(this)
            .setTitle("تنبيه أمني قبل التصدير")
            .setMessage("سيحتوي الملف المُصدّر على كلمات المرور الفعلية وبيانات المستخدمين. احفظه في مكان آمن ولا تشاركه. هل تريد المتابعة؟")
            .setNegativeButton("إلغاء", null)
            .setPositiveButton("متابعة") { _, _ -> launchExport(type) }
            .show()
    }

    private fun launchExport(type: String) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            this.type = if (type == "pdf") "application/pdf" else
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            putExtra(Intent.EXTRA_TITLE, if (type == "pdf") "AGRO-TRUCK-PASSWORDS.pdf" else "AGRO-TRUCK-PASSWORDS.xlsx")
        }
        startActivityForResult(intent, if (type == "pdf") 902 else 901)
    }

    @Deprecated("Activity result compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null || !unlocked) return
        try {
            contentResolver.openOutputStream(data.data!!)?.use { out ->
                if (requestCode == 901) writeXlsx(out) else if (requestCode == 902) writePdf(out)
            }
            addAudit("تم تصدير بيانات الخزنة بصيغة ${if (requestCode == 901) "Excel" else "PDF"}")
            toast("اكتمل التصدير. احفظ الملف في مكان آمن.")
        } catch (e: Exception) {
            warn("تعذر إنشاء الملف: ${e.message ?: "خطأ غير معروف"}")
        }
    }

    private fun writeXlsx(out: OutputStream) {
        val rows = mutableListOf(listOf("الخدمة", "اسم المستخدم", "كلمة المرور", "ملاحظات"))
        entries.forEach { rows.add(listOf(it.service, it.username, it.password, it.notes)) }
        val sheet = buildString {
            append("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>""")
            rows.forEachIndexed { ri, row ->
                append("<row r=\"${ri + 1}\">")
                row.forEachIndexed { ci, value ->
                    val col = listOf("A", "B", "C", "D")[ci]
                    append("<c r=\"$col${ri + 1}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">${xml(value)}</t></is></c>")
                }
                append("</row>")
            }
            append("</sheetData></worksheet>")
        }
        ZipOutputStream(out).use { zip ->
            fun entry(name: String, content: String) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(content.toByteArray(Charsets.UTF_8))
                zip.closeEntry()
            }
            entry("[Content_Types].xml", """<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>""")
            entry("_rels/.rels", """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>""")
            entry("xl/workbook.xml", """<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Passwords" sheetId="1" r:id="rId1"/></sheets></workbook>""")
            entry("xl/_rels/workbook.xml.rels", """<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>""")
            entry("xl/worksheets/sheet1.xml", sheet)
        }
    }

    private fun writePdf(out: OutputStream) {
        val doc = PdfDocument()
        val pageW = 595
        val pageH = 842
        val margin = 36f
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.BLACK; textSize = 10f }
        var pageNumber = 0
        var page = doc.startPage(PdfDocument.PageInfo.Builder(pageW, pageH, ++pageNumber).create())
        var canvas = page.canvas
        var y = 48f
        fun startNewPage() {
            doc.finishPage(page)
            page = doc.startPage(PdfDocument.PageInfo.Builder(pageW, pageH, ++pageNumber).create())
            canvas = page.canvas
            y = 48f
        }
        paint.textSize = 16f
        paint.typeface = Typeface.DEFAULT_BOLD
        canvas.drawText("AGRO TRUCK PRO - Password Vault", margin, y, paint)
        y += 28f
        paint.textSize = 9f
        paint.typeface = Typeface.DEFAULT
        canvas.drawText("CONFIDENTIAL: This report contains actual passwords.", margin, y, paint)
        y += 28f
        entries.forEachIndexed { index, item ->
            if (y > pageH - 100) startNewPage()
            paint.typeface = Typeface.DEFAULT_BOLD
            paint.textSize = 12f
            canvas.drawText("${index + 1}. ${pdfSafe(item.service)}".take(90), margin, y, paint)
            y += 18f
            paint.typeface = Typeface.DEFAULT
            paint.textSize = 10f
            listOf("Username: ${item.username}", "Password: ${item.password}", "Notes: ${item.notes}")
                .forEach { text ->
                    if (y > pageH - 45) startNewPage()
                    canvas.drawText(pdfSafe(text).take(105), margin + 8f, y, paint)
                    y += 15f
                }
            y += 10f
        }
        doc.finishPage(page)
        doc.writeTo(out)
        doc.close()
    }

    private fun pdfSafe(s: String) = s.replace('\n', ' ').replace('\r', ' ')
    private fun xml(s: String): String = s.replace("&", "&amp;").replace("<", "&lt;")
        .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;")
    private fun addAudit(event: String) {
        val stamp = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.getDefault())
            .format(java.util.Date())
        audit.add("$stamp | $event")
        while (audit.size > 300) audit.removeAt(0)
        prefs.edit().putString("audit_log", audit.joinToString("\n")).apply()
    }
    private fun loadAudit() {
        audit.clear()
        prefs.getString("audit_log", "")?.lines()?.filter { it.isNotBlank() }?.let { audit.addAll(it) }
    }
    private fun showAudit() {
        AlertDialog.Builder(this).setTitle("سجل العمليات")
            .setMessage(if (audit.isEmpty()) "لا توجد عمليات." else audit.takeLast(50).asReversed().joinToString("\n\n"))
            .setPositiveButton("إغلاق", null).show()
    }

    private fun page(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        layoutDirection = View.LAYOUT_DIRECTION_RTL
        setPadding(dp(16), dp(16), dp(16), dp(28))
        setBackgroundColor(pale)
    }
    private fun header(t: String) = TextView(this).apply {
        text = t; textSize = 22f; setTextColor(Color.WHITE); gravity = Gravity.CENTER
        setPadding(dp(16), dp(22), dp(16), dp(22)); setBackgroundColor(green)
        typeface = Typeface.DEFAULT_BOLD
    }
    private fun note(t: String) = TextView(this).apply {
        text = t; textSize = 14f; setTextColor(Color.DKGRAY)
        setPadding(dp(12), dp(12), dp(12), dp(12)); setBackgroundColor(Color.WHITE)
    }
    private fun section(t: String) = TextView(this).apply {
        text = t; textSize = 18f; setTextColor(green); typeface = Typeface.DEFAULT_BOLD
        setPadding(0, dp(18), 0, dp(10))
    }
    private fun line(t: String) = TextView(this).apply {
        text = t; textSize = 14f; setTextColor(Color.DKGRAY); setPadding(0, dp(5), 0, dp(5))
    }
    private fun field(parent: LinearLayout, label: String, secret: Boolean, value: String = ""): EditText {
        val edit = EditText(this).apply {
            hint = label
            setText(value)
            textSize = 16f
            inputType = if (secret) 129 else 1 or 0x20000
            setPadding(dp(12), dp(10), dp(12), dp(10))
            setBackgroundColor(Color.WHITE)
        }
        parent.addView(edit, match())
        return edit
    }
    private fun action(label: String, color: Int, click: () -> Unit): Button =
        Button(this).apply {
            text = label; textSize = 14f; setTextColor(Color.WHITE)
            setBackgroundColor(color); setOnClickListener { click() }
        }
    private fun match() = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply { bottomMargin = dp(8) }
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun warn(text: String) {
        AlertDialog.Builder(this).setTitle("تنبيه").setMessage(text)
            .setPositiveButton("حسناً", null)
            .setIcon(android.R.drawable.ic_dialog_alert).show()
    }
    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()
}
