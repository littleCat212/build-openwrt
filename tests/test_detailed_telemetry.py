import contextlib,hashlib,io,json,os,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
with patch.dict(os.environ,{"RUNNER_TEMP":tempfile.gettempdir()}):
 import public_runner as runner
import custom_image
from safe_build_log import SafeBuildLog
class TransferTests(unittest.TestCase):
 def test_download_measured_bytes(self):
  class Response(io.BytesIO):
   url="https://example.invalid/archive"
   headers={"Content-Length":"9"}
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/"archive";raw=b"firmware!"
   output=io.StringIO()
   with patch.object(custom_image,"urlopen",return_value=Response(raw)),contextlib.redirect_stdout(output):
    custom_image.download(Response.url,f,hashlib.sha256(raw).hexdigest())
   self.assertEqual(f.read_bytes(),raw)
   log=SafeBuildLog();log.feed(output.getvalue().encode())
   events=[e[1:] for e in log.events]
   self.assertTrue(any(e[0]=="fetch" and e[1:3]==[9,9] for e in events))
   self.assertIn(["verified"],events)
 def test_upload_acknowledged_bytes_and_sequence(self):
  with tempfile.TemporaryDirectory() as d:
   state=Path(d);(state/"firmware").mkdir();(state/"firmware"/"image.img").write_bytes(b"123456789")
   (state/"job.json").write_text(json.dumps({"id":"fixture"}))
   (state/"safe-log.json").write_text(json.dumps({"v":3,"seq":1,"events":[[0,"export"]]}))
   (state/"log-start").write_text(str(time.monotonic()))
   calls=[]
   def api(action,id="",data=b"",*args,**kw):
    calls.append((action,data));return {}
   with patch.object(runner,"STATE",state),patch.object(runner,"CHUNK",4),patch.object(runner,"api",side_effect=api):runner.finish(True)
   logs=[json.loads(data) for action,data in calls if action=="log"]
   self.assertEqual([x["seq"] for x in logs],[2,3,4])
   self.assertEqual(logs[-2]["events"][-1][1:4],["upload_bytes",9,9])
   self.assertEqual(logs[-1]["events"][-1][1:],["upload_done",1,9,0])
   self.assertEqual(sum(len(data) for action,data in calls if action=="file-part"),9)
   self.assertEqual(calls[-1][0],"files-finish")
if __name__=="__main__":unittest.main()
