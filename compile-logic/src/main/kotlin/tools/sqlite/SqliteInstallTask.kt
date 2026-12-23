/*
 * Copyright (C) 2026 Maanrifa Bacar Ali
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package tools.sqlite

import SQLITE3
import SQLITE3MC_AMALGAMATION
import SQLITE_VERSION_FILE
import komple.task.hasChanged
import komple.task.install.InstallTask
import modules.configureSqliteWasmTrunk
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import replacePrefix

/**
 * Task responsible for installing SQLite.
 */
@CacheableTask
internal abstract class SqliteInstallTask : InstallTask() {

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val ksqliteDirectory: DirectoryProperty

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sqliteMcDirectory: DirectoryProperty

    @TaskAction
    fun install() {
        val tracker = tracker.get()

        if (!tracker.hasChanged()) {
            didWork = false
            return logger.lifecycle("Reusing previously installed SQLite")
        }

        val inputDirectory = inputDirectory.get().asFile
        val outputDirectory = outputDirectory.get().asFile

        fileOperations.delete {
            delete(outputDirectory)
        }

        fileOperations.copy {
            from(sqliteMcDirectory) {
                include("sqlite3.c", "sqlite3.h")
            }

            from(inputDirectory)
            into(outputDirectory)

            // This file is problematic with C++ as some headers include a <version> header
            // which is resolved as this file due to case insensitivity on some file systems
            exclude(SQLITE_VERSION_FILE)
        }

        configureSqliteWasmTrunk(
            ksqliteDirectory = ksqliteDirectory.get().asFile,
            sqliteDirectory = outputDirectory
        )
    }
}