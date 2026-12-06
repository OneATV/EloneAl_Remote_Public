package ru.eloneal.remote.host

import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.UUID

/**
 * Per-session virtual filesystem exposing only shared Android storage.
 * Remote paths are opaque tokens, never actual device paths; Android's
 * all-files permission is checked again for every operation.
 */
internal class HostAndroidFiles(private val context: android.content.Context) {
    companion object {
        private const val ROOT = "/android"
        private const val MAX_NODES = 4096
        private const val MAX_SCAN = 5000
        private const val MAX_FILE = 16L * 1024 * 1024 * 1024

        fun isAvailable(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            Environment.isExternalStorageManager()

        fun status(): String = when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.R ->
                "Полный доступ к файлам требуется Android 11 или новее"
            isAvailable() -> "Доступ ко всем общим файлам Android разрешён"
            else -> "Доступ к файлам Android выключен. Разреши «Доступ ко всем файлам»"
        }

        fun validName(name: String): Boolean {
            if (name.isBlank() || name.toByteArray(Charsets.UTF_8).size > 240 ||
                name == "." || name == ".." ||
                name.last() == '.' || name.last() == ' ' ||
                name.any { it.code < 32 || it in "\\/:\"<>|?*" }) return false
            val prefix = name.substringBefore('.').uppercase(java.util.Locale.ROOT)
            return prefix !in setOf(
                "CON", "PRN", "AUX", "NUL",
                "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
            )
        }
    }

    data class FileSource(val file: File, val name: String, val size: Long)
    private data class Node(
        val file: File, val volume: File, val parent: String,
        val name: String, val dir: Boolean, val size: Long,
    )
    private data class Found(
        val file: File, val name: String, val dir: Boolean, val size: Long,
    )

    private val roots = ArrayList<File>()
    private val paths = HashMap<String, Node>()
    private val indexed = HashMap<String, String>()

    init {
        checkPermission()
        val manager = context.getSystemService(StorageManager::class.java)
        for (volume in manager.storageVolumes.sortedByDescending { it.isPrimary }) {
            val dir = volume.directory
            if (dir != null && dir.isDirectory && dir.canRead()) {
                val canonical = dir.canonicalFile
                if (roots.none { it.path == canonical.path }) roots.add(canonical)
            }
        }
        if (roots.isEmpty()) throw IOException("Не найдено доступное хранилище Android")
    }

    private fun checkPermission() {
        if (!isAvailable()) throw IOException("Доступ ко всем файлам Android не разрешён")
    }

    private fun inside(file: File, volume: File): Boolean {
        if (Files.isSymbolicLink(file.toPath())) return false
        val normalized = file.canonicalFile.path
        val base = volume.canonicalPath
        return normalized == base || normalized.startsWith(base + File.separator)
    }

    private fun get(path: String): Node {
        checkPermission()
        val entry = paths[path] ?: throw IOException("Недопустимый путь Android")
        if (!inside(entry.file, entry.volume)) throw IOException("Путь вышел за пределы хранилища")
        return entry
    }

    private fun entries(dir: Node): List<Found> {
        checkPermission()
        if (!dir.dir || !dir.file.isDirectory) throw IOException("Это не папка")
        val found = ArrayList<Found>()
        val listing = dir.file.listFiles() ?: throw IOException("Android запретил открыть каталог")
        for (file in listing) {
            if (found.size >= MAX_SCAN) break
            if (file.name.isBlank() || !inside(file, dir.volume)) continue
            if (!file.isDirectory && !file.isFile) continue
            found.add(Found(file, file.name, file.isDirectory, if (file.isFile) file.length() else 0))
        }
        return found
    }

    private fun register(parent: String, volume: File, f: Found): String {
        if (!inside(f.file, volume)) throw IOException("Недоступный путь Android")
        val key = f.file.canonicalPath
        val existing = indexed[key]
        val path = existing ?: run {
            if (paths.size >= MAX_NODES) throw IOException(
                "Слишком много объектов в сеансе; переподключи файловый менеджер",
            )
            ROOT + "/" + UUID.randomUUID().toString().replace("-", "")
        }
        paths[path] = Node(f.file, volume, parent, f.name, f.dir, f.size)
        indexed[key] = path
        return path
    }

    fun list(path: String, offset: Int): JSONObject {
        checkPermission()
        if (path.isEmpty()) {
            val array = JSONArray()
            for ((i, volume) in roots.withIndex()) {
                val name = if (i == 0) "Внутренняя память" else "Накопитель " + (i + 1)
                array.put(JSONObject().put("name", name)
                    .put("path", register("", volume, Found(volume, name, true, 0)))
                    .put("dir", true).put("size", 0))
            }
            return JSONObject().put("path", "").put("parent", JSONObject.NULL)
                .put("roots", true).put("truncated", false)
                .put("offset", 0).put("total", array.length()).put("entries", array)
        }
        val folder = get(path)
        val all = entries(folder).sortedWith(
            compareByDescending<Found> { it.dir }.thenBy { it.name.lowercase() },
        )
        val start = offset.coerceIn(0, all.size)
        val result = JSONArray()
        var shown = 0
        for (entry in all.drop(start).take(120)) {
            result.put(JSONObject().put("name", entry.name)
                .put("path", register(path, folder.volume, entry))
                .put("dir", entry.dir).put("size", entry.size.coerceAtLeast(0)))
            if (shown > 0 && result.toString().toByteArray(Charsets.UTF_8).size > 23_000) {
                result.remove(result.length() - 1)
                break
            }
            shown++
        }
        return JSONObject().put("path", path)
            .put("parent", folder.parent)
            .put("roots", false).put("truncated", start + shown < all.size)
            .put("offset", start).put("total", all.size).put("entries", result)
    }

    private fun noDuplicate(parent: Node, name: String, except: File? = null) {
        if (entries(parent).any {
            it.file != except && it.name.equals(name, ignoreCase = true)
        }) throw IOException("Файл или папка с таким именем уже существует")
    }

    fun source(path: String): FileSource {
        val n = get(path)
        if (!n.file.isFile || n.dir || !validName(n.name))
            throw IOException("Выбран не обычный файл Android")
        val size = n.file.length()
        if (size !in 0..MAX_FILE) throw IOException("Размер файла не поддерживается")
        return FileSource(n.file, n.name, size)
    }

    fun createTemporaryFile(directory: String, name: String): File {
        val parent = get(directory)
        if (!parent.dir || !parent.file.isDirectory || !validName(name))
            throw IOException("Недопустимая папка или имя")
        noDuplicate(parent, name)
        val temp = File.createTempFile(".eloneal-", ".partial", parent.file)
        if (!inside(temp, parent.volume)) {
            temp.delete()
            throw IOException("Некорректный временный путь")
        }
        return temp
    }

    fun finishFile(temp: File, directory: String, name: String): File {
        val parent = get(directory)
        if (!parent.dir || !validName(name) ||
            temp.parentFile?.canonicalFile != parent.file.canonicalFile)
            throw IOException("Нельзя сохранить файл за пределами хранилища")
        noDuplicate(parent, name)
        val target = File(parent.file, name)
        if (!inside(target, parent.volume)) throw IOException("Некорректный конечный путь")
        Files.move(temp.toPath(), target.toPath()) // never overwrite
        return target
    }

    fun deleteIncomplete(file: File) {
        try { file.delete() } catch (_: Exception) { }
    }

    fun edit(op: String, path: String, newName: String?): JSONObject {
        checkPermission()
        when (op) {
            "mkdir" -> {
                val parent = get(path)
                val name = newName ?: throw IOException("Имя папки не указано")
                if (!validName(name) || !parent.dir) throw IOException("Недопустимая папка")
                noDuplicate(parent, name)
                val target = File(parent.file, name)
                if (!inside(target, parent.volume) || !target.mkdir())
                    throw IOException("Не удалось создать папку")
            }
            "rename" -> {
                val n = get(path)
                if (n.parent.isEmpty()) throw IOException("Нельзя переименовать накопитель")
                val name = newName ?: throw IOException("Новое имя не указано")
                if (!validName(name)) throw IOException("Недопустимое новое имя")
                val parent = get(n.parent)
                noDuplicate(parent, name, n.file)
                val target = File(parent.file, name)
                if (!inside(target, n.volume)) throw IOException("Недопустимый путь")
                Files.move(n.file.toPath(), target.toPath()) // never overwrite
                paths.remove(path)
                indexed.remove(n.file.canonicalPath)
            }
            "remove" -> {
                val n = get(path)
                if (n.parent.isEmpty()) throw IOException("Нельзя удалить накопитель")
                if (n.file.isDirectory && entries(n).isNotEmpty())
                    throw IOException("Можно удалить только пустую папку")
                if (!n.file.delete()) throw IOException("Android отказал в удалении")
                paths.remove(path)
                indexed.remove(n.file.canonicalPath)
            }
            else -> throw IOException("Неизвестная команда файлового менеджера")
        }
        return JSONObject().put("ok", true)
    }
}
