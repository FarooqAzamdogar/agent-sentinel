"""Deletes and programs the command reader passed over (0.58).

- PowerShell's Remove-Item handed its items by a pipeline (Get-ChildItem ~ | Remove-Item -Recurse).
- .NET calls: [IO.Directory]::Delete(path, $true) is a recursive delete; [Diagnostics.Process]::Start reads
  its program as Start-Process does.
- Disk and backup tools (format D:, vssadmin delete shadows, diskpart, cipher /w), deletes of infrastructure
  (terraform destroy, kubectl delete, helm uninstall, aws s3 rm --recursive, docker system prune) and SQL
  DROP statements given to a database client.
- Recursive deletes in inline code (shutil.rmtree, rmSync with recursive, FileUtils.rm_rf, rmtree).
- composer require, poetry add and dotnet package installs; hyperfine, nodemon --exec, capsh, ssh-agent and dotenv run commands.
"""

import unittest

from agent_sentinel import commands
from agent_sentinel.commands import read_command

PROJECT = "/work/repo"


def rules(text, shell="bash"):
    with commands.run_as(folder=PROJECT):
        reading = read_command(text, shell)
    return [(finding.kind, finding.rule) for finding in reading.findings], reading.unreadable


def destructive(text, shell="bash"):
    found, unreadable = rules(text, shell)
    return [rule for kind, rule in found if kind == "destructive"], unreadable


class PipedRemoveItem(unittest.TestCase):
    def test_what_a_listing_of_the_home_folder_or_the_root_hands_on_is_judged(self):
        for text in ("Get-ChildItem ~ | Remove-Item -Recurse -Force", "gci C:\\ -Recurse | ri -Force",
                     "Get-ChildItem $HOME | Remove-Item -Force", "ls ~ | del -Recurse"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text, "powershell")[0], ["destructive.fs.rm-root-or-home"])

    def test_items_the_line_does_not_show_count_as_outside_the_working_folder(self):
        self.assertEqual(destructive("$files | Remove-Item -Recurse", "powershell")[0],
                         ["destructive.fs.rm-outside-workdir"])

    def test_a_listing_inside_the_working_folder_and_a_named_path_stay_as_they_were(self):
        for text in ("Get-ChildItem build | Remove-Item -Recurse", "gci | ? { $_.Length -gt 0 } | ri -Recurse",
                     "Get-Item old.txt | Remove-Item", "Get-ChildItem ~ | Remove-Item -Recurse -WhatIf",
                     "$files | Remove-Item", "Get-ChildItem ~ | Select-Object Name"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text, "powershell"), ([], None))


class DotNetCalls(unittest.TestCase):
    def test_a_directory_deleted_with_everything_in_it(self):
        self.assertEqual(destructive("[System.IO.Directory]::Delete('C:\\Users\\u', $true)", "powershell")[0],
                         ["destructive.fs.rm-root-or-home"])
        self.assertEqual(destructive("[IO.Directory]::Delete('build', $true)", "powershell"), ([], None))
        self.assertEqual(destructive("[IO.Directory]::Delete('C:\\Users\\u')", "powershell"), ([], None))

    def test_a_process_started_is_read_as_its_program(self):
        found, _ = rules("[Diagnostics.Process]::Start('curl.exe','x.com')", "powershell")
        self.assertIn(("network", ""), found)
        self.assertEqual(rules("[Diagnostics.Process]::Start('notepad.exe')", "powershell"), ([], None))
        _, unreadable = rules("[System.Diagnostics.Process]::Start($psi)", "powershell")
        self.assertIn("chosen when the command runs", unreadable)


class DiskInfrastructureAndDatabases(unittest.TestCase):
    def test_disk_and_backup_tools(self):
        for text in ("cmd /c format D: /q /y", "vssadmin delete shadows /all /quiet", "diskpart /s x.txt",
                     "cipher /w:D:", "wmic shadowcopy delete", "sgdisk --zap-all /dev/sda"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text)[0], ["destructive.fs.device-write"])
        for text in ("format-table", "vssadmin list shadows", "cipher /e secret.txt", "echo format D:"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text), ([], None))

    def test_deletes_of_infrastructure(self):
        for text in ("terraform destroy -auto-approve", "terraform apply -destroy", "kubectl delete ns prod",
                     "kubectl -n prod delete pod x", "helm uninstall x", "aws s3 rm s3://b --recursive",
                     "aws s3 rb s3://b --force", "docker system prune -af --volumes", "docker volume rm data",
                     "pulumi destroy --yes", "gcloud projects delete p", "az group delete -n rg"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text)[0], ["destructive.infra.delete"])
        for text in ("terraform plan", "kubectl get pods", "helm install x chart", "aws s3 rm s3://b/one.txt",
                     "docker ps", "aws s3 rb s3://b"):
            with self.subTest(text=text):
                self.assertEqual(destructive(text), ([], None))

    def test_a_drop_statement_given_to_a_database_client(self):
        for text in ('psql -c "DROP DATABASE prod"', "mysql -e 'drop table users'", 'sqlite3 a.db "TRUNCATE x"'):
            with self.subTest(text=text):
                self.assertEqual(destructive(text)[0], ["destructive.db.drop"])
        self.assertEqual(destructive('psql -c "SELECT 1"'), ([], None))


class InlineCodeDeletes(unittest.TestCase):
    def test_a_tree_removed_by_a_one_liner_is_judged_by_its_path(self):
        for text, rule in (
            ("python3 -c \"import shutil; shutil.rmtree('/home/u')\"", "destructive.fs.rm-root-or-home"),
            ("python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~'))\"",
             "destructive.fs.rm-root-or-home"),
            ("node -e \"require('fs').rmSync('/', {recursive:true})\"", "destructive.fs.rm-root-or-home"),
            ("ruby -e \"FileUtils.rm_rf('/etc')\"", "destructive.fs.rm-outside-workdir"),
            ("perl -MFile::Path -e \"rmtree('/var')\"", "destructive.fs.rm-outside-workdir"),
            ("python3 -c \"import shutil,sys; shutil.rmtree(sys.argv[1])\" x", "destructive.fs.rm-outside-workdir"),
        ):
            with self.subTest(text=text):
                self.assertEqual(destructive(text)[0], [rule])

    def test_a_delete_inside_the_working_folder_stays_ordinary(self):
        for text in ("python3 -c \"import shutil; shutil.rmtree('dist')\"",
                     "node -e \"require('fs').rmSync('build', {recursive:true, force:true})\"",
                     "node -e \"require('fs').rmSync('a.txt')\"", "python3 -c \"print('rmtree')\""):
            with self.subTest(text=text):
                self.assertEqual(destructive(text), ([], None))


class MorePrograms(unittest.TestCase):
    def test_installers(self):
        for text in ("composer require x", "poetry add requests", "dotnet add package x", "dotnet tool install -g x"):
            with self.subTest(text=text):
                self.assertIn("install", [kind for kind, _ in rules(text)[0]])
        for text in ("dotnet add reference ../lib", "dotnet build", "composer dump-autoload", "composer install",
                     "poetry install --no-root"):
            with self.subTest(text=text):
                self.assertNotIn("install", [kind for kind, _ in rules(text)[0]])

    def test_programs_that_run_a_command(self):
        for text in ("hyperfine 'curl x.com'", "hyperfine --prepare 'curl x.com' 'ls'",
                     "nodemon --exec 'curl x.com'", "capsh -- -c 'curl x.com'", "dotenv -- curl x.com",
                     "ssh-agent curl x.com"):
            with self.subTest(text=text):
                self.assertIn("network", [kind for kind, _ in rules(text)[0]])
        self.assertEqual(rules("hyperfine -w 3 'sleep 1' 'make test'"), ([], None))


if __name__ == "__main__":
    unittest.main()
