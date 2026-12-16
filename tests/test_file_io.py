import errno,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tools.file_io import replace_checkpoint,DELAYS,ATTEMPTS
from tools.reporting import write_json
from tools.study import atomic_json


def locked(code=5):
    error=PermissionError(errno.EACCES,'Offline simulated Windows lock');error.winerror=code;return error


class FileIOTests(unittest.TestCase):
    def test_same_staged_bytes_replace_after_bounded_transient_windows_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);old=p/'row.json';staged=p/'row.json.tmp';old.write_text('old');staged.write_text('new')
            real=Path.replace;attempts=[]
            def replace(source,target):
                attempts.append(str(target));self.assertEqual('old',old.read_text());self.assertEqual('new',source.read_text())
                if len(attempts)<4:raise locked((5,32,33)[len(attempts)-1])
                return real(source,target)
            with patch.object(Path,'replace',replace),patch('tools.file_io.time.sleep') as sleep:replace_checkpoint(staged,old)
            self.assertEqual([x.args[0] for x in sleep.call_args_list],list(DELAYS[:3]))
            self.assertEqual('new',old.read_text());self.assertFalse(staged.exists());self.assertEqual(4,len(attempts))

    def test_permanent_failures_preserve_last_checkpoint_and_staged_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);old=p/'row.json';stage=p/'row.json.tmp';old.write_text('old');stage.write_text('new')
            for error,expected in [(locked(),ATTEMPTS),(PermissionError('real permissions'),1),(OSError(errno.ENOSPC,'full'),1)]:
                with patch.object(Path,'replace',side_effect=error) as replace,patch('tools.file_io.time.sleep') as sleep:
                    with self.assertRaises(type(error)):replace_checkpoint(stage,old)
                    self.assertEqual(expected,replace.call_count);self.assertEqual(expected-1,sleep.call_count)
                self.assertEqual('old',old.read_text());self.assertEqual('new',stage.read_text())

    def test_research_and_ledger_writers_both_retry_without_changing_serialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            for writer in (write_json,atomic_json):
                path=Path(tmp)/writer.__name__;real=Path.replace;calls=[]
                def replace(source,target):
                    calls.append(str(target))
                    if len(calls)==1:raise locked()
                    return real(source,target)
                with patch.object(Path,'replace',replace),patch('tools.file_io.time.sleep'):writer(path,{'value':'retained'})
                self.assertEqual({'value':'retained'},json.loads(path.read_text()));self.assertEqual(2,len(calls))


if __name__=='__main__':unittest.main()
