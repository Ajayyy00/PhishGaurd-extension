using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
class Host {
 const string origin="chrome-extension://kgjbmgphclooboodlmfpdkpnmbcgbicl";
 static int Main(string[] args) {
  try {
   if(args.Length<1 || args[0]!=origin+"/")return 1;
   var d=AppDomain.CurrentDomain.BaseDirectory;
#if !CONTINUING
   if(DateTime.Today>=new DateTime(2027,1,7))return 2;
#endif
   if(!File.Exists(Path.Combine(d,"clearance")))return 2;
   foreach(string s in new[]{"CLOSED","REVIEWED","REVOKED","stop"})if(File.Exists(Path.Combine(d,s)))return 2;
   using(var reader=new BinaryReader(Console.OpenStandardInput()))
   using(var writer=new BinaryWriter(Console.OpenStandardOutput())){
    int n=reader.ReadInt32();
    if(n<1||n>128||Encoding.UTF8.GetString(reader.ReadBytes(n))!="{\"op\":\"session\"}")return 3;
    string exp=((long)(DateTime.UtcNow-new DateTime(1970,1,1)).TotalSeconds+90).ToString();
    if((DateTime.UtcNow-new DateTime(1970,1,1)).TotalSeconds>=long.Parse(File.ReadAllText(Path.Combine(d,"end"))))return 2;
    var seed=File.ReadAllBytes(Path.Combine(d,"seed"));
    if(seed.Length!=32)return 4;
    using(var h=new HMACSHA256(seed)){
     string key=BitConverter.ToString(h.ComputeHash(Encoding.ASCII.GetBytes(origin+exp))).Replace("-","").ToLowerInvariant();
     var b=Encoding.ASCII.GetBytes("{\"exp\":\""+exp+"\",\"key\":\""+key+"\"}");
     writer.Write(b.Length);writer.Write(b);writer.Flush();
    }
   }
   return 0;
  } catch{return 5;}
 }
}
