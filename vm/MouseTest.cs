using System;
using System.Drawing;
using System.Windows.Forms;
public class MouseTest : Form {
  Label l;
  int moves=0,downs=0,ups=0,clicks=0;
  public MouseTest() {
    Text="MouseTest ready";
    Width=900; Height=420; BackColor=Color.White;
    l=new Label();l.Dock=DockStyle.Fill;l.Font=new Font("Arial",22);l.TextAlign=ContentAlignment.MiddleCenter;
    l.Text="MOUSE TEST READY";
    Controls.Add(l);
    l.MouseMove += delegate(object s,MouseEventArgs e){MoveEvent();};
    l.MouseDown += delegate(object s,MouseEventArgs e){DownEvent();};
    l.MouseUp += delegate(object s,MouseEventArgs e){UpEvent();};
    l.MouseClick += delegate(object s,MouseEventArgs e){ClickEvent();};
    UpdateText();
  }
  void UpdateText(){l.Text="moves="+moves+" downs="+downs+" ups="+ups+" clicks="+clicks;Text=l.Text;}
  void MoveEvent(){moves++;UpdateText();}
  void DownEvent(){downs++;BackColor=Color.LightGreen;l.BackColor=Color.LightGreen;UpdateText();}
  void UpEvent(){ups++;BackColor=Color.LightBlue;l.BackColor=Color.LightBlue;UpdateText();}
  void ClickEvent(){clicks++;BackColor=Color.Yellow;l.BackColor=Color.Yellow;UpdateText();}
  protected override void OnMouseMove(MouseEventArgs e){MoveEvent();base.OnMouseMove(e);}
  protected override void OnMouseDown(MouseEventArgs e){DownEvent();base.OnMouseDown(e);}
  protected override void OnMouseUp(MouseEventArgs e){UpEvent();base.OnMouseUp(e);}
  protected override void OnMouseClick(MouseEventArgs e){ClickEvent();base.OnMouseClick(e);}
  [STAThread] static void Main(){Application.Run(new MouseTest());}
}
