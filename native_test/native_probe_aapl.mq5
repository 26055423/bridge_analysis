#property version   "1.00"
#property script_show_inputs false

void OnStart()
{
   Print("NATIVE_PROBE_AAPL_START");
   Sleep(30000);
   string sym = "AAPL";
   SymbolSelect(sym, true);
   double ask = SymbolInfoDouble(sym, SYMBOL_ASK);
   if(ask <= 0.0) ask = SymbolInfoDouble(sym, SYMBOL_LAST);
   MqlTradeRequest req;
   MqlTradeResult res;
   ZeroMemory(req);
   ZeroMemory(res);
   req.action = TRADE_ACTION_DEAL;
   req.symbol = sym;
   req.volume = 1.0;
   req.type = ORDER_TYPE_BUY;
   req.price = ask;
   req.deviation = 100;
   req.magic = 6416;
   req.comment = "native-probe-aapl";
   req.type_filling = ORDER_FILLING_FOK;
   req.type_time = ORDER_TIME_GTC;
   bool ok = OrderSend(req, res);
   PrintFormat("NATIVE_PROBE_AAPL_OPEN ok=%d ret=%u deal=%I64u order=%I64u price=%f", ok, res.retcode, res.deal, res.order, ask);
   Sleep(30000);
}
