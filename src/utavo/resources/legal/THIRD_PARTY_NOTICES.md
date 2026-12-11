# Third-Party Notices

UTAVO is licensed under the MIT License. Certain security assessment modules in `src/utavo/security/` incorporate and adapt logic migrated from **SecurityWorkbench**, which is licensed under the **Apache License, Version 2.0**.

## SecurityWorkbench (Apache License 2.0)

- **Origin**: SecurityWorkbench (pre-migration commit `97ec7d3`, local archive `SECURITYWORKBENCH_PRE_MIGRATION_RECOVERY.zip`)
- **License**: Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
- **Migrated / Adapted Components**:
  - `src/utavo/security/parsers.py`: Scope-validated output parsers for `nmap`, `httpx`, `nuclei`, `subfinder`, `dnsx`, `katana`, and `holehe` (adapted from `server/src/adapters/parsers.ts`).
  - `src/utavo/security/profiles.py`: Four-tier security profile governance model (`internal-repository`, `safe-external`, `authorized-active`, `approved-resilience`).
  - `src/utavo/security/resilience_lab.py`: Local loopback-only resilience verification scenarios (`baseline`, `burst`, `defense_comparison`).
  - `src/utavo/security/assessment.py`: Evidence-backed repository security checks and secret redaction.

Unless required by applicable law or agreed to in writing, software distributed under the Apache License 2.0 is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the Apache License, Version 2.0 for the specific language governing permissions and limitations under the License.
