/*
 * Copyright 2025 illimité
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package us.illimite.keycloak.idpsetup.e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import org.junit.Test;

public class ProcessRunnerTest {

    @Test
    public void drainsLargeOutputWithoutBlockingProcessExit() {
        ProcessRunner.Result result = ProcessRunner.run(javaCommand("large-output"), null, Duration.ofSeconds(10));
        assertEquals(0, result.exitCode());
        assertTrue(result.output().contains("line-19999-abcdefghijklmnopqrstuvwxyz"));
    }

    @Test
    public void destroysAProcessThatExceedsItsTimeout() {
        IllegalStateException error = assertThrows(IllegalStateException.class,
                () -> ProcessRunner.run(javaCommand("hang"), null, Duration.ofMillis(500)));
        assertTrue(error.getMessage().startsWith("command timed out:"));
    }

    private static List<String> javaCommand(String mode) {
        String executable = System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java";
        String java = Path.of(System.getProperty("java.home"), "bin", executable).toString();
        return List.of(java, "-cp", System.getProperty("java.class.path"),
                ProcessRunnerFixture.class.getName(), mode);
    }
}
