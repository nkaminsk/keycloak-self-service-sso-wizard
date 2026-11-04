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

public final class ProcessRunnerFixture {
    private ProcessRunnerFixture() {
    }

    public static void main(String[] args) throws Exception {
        if ("large-output".equals(args[0])) {
            for (int i = 0; i < 20_000; i++) {
                System.out.println("line-" + i + "-abcdefghijklmnopqrstuvwxyz");
            }
            return;
        }
        if ("hang".equals(args[0])) {
            System.out.println("started");
            System.out.flush();
            Thread.sleep(60_000);
            return;
        }
        throw new IllegalArgumentException("unknown fixture mode");
    }
}
