#property version   "1.00"
#property script_show_inputs false

void OnStart()
{
   Print("NATIVE_PROBE_XAUUSD_START");
   Sleep(30000);
   string sym = "XAUUSD";
   double ask = SymbolInfoDouble(sym, SYMBOL_ASK);
   MqlTradeRequest req;
   MqlTradeResult res;
   ZeroMemory(req);
   ZeroMemory(res);
   req.action = TRADE_ACTION_DEAL;
   req.symbol = sym;
   req.volume = 0.01;
   req.type = ORDER_TYPE_BUY;
   req.price = ask;
   req.deviation = 100;
   req.magic = 6416;
   req.comment = "native-probe-xauusd";
   req.type_filling = ORDER_FILLING_IOC;
   req.type_time = ORDER_TIME_GTC;
   bool ok = OrderSend(req, res);
   PrintFormat("NATIVE_PROBE_XAUUSD_OPEN ok=%d ret=%u deal=%I64u order=%I64u price=%f", ok, res.retcode, res.deal, res.order, ask);
   Sleep(2000);
   for(int i = PositionsTotal() - 1; i >= 0; i--)
   {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0) continue;
      if(!PositionSelectByTicket(ticket)) continue;
      if(PositionGetString(POSITION_SYMBOL) != sym) continue;
      double vol = PositionGetDouble(POSITION_VOLUME);
      ENUM_POSITION_TYPE ptype = (ENUM_POSITION_TYPE)PositionGetInteger(POSITION_TYPE);
      MqlTradeRequest close_req;
      MqlTradeResult close_res;
      ZeroMemory(close_req);
      ZeroMemory(close_res);
      close_req.action = TRADE_ACTION_DEAL;
      close_req.symbol = sym;
      close_req.volume = vol;
      close_req.position = ticket;
      close_req.type = (ptype == POSITION_TYPE_BUY) ? ORDER_TYPE_SELL : ORDER_TYPE_BUY;
      close_req.price = SymbolInfoDouble(sym, (ptype == POSITION_TYPE_BUY) ? SYMBOL_BID : SYMBOL_ASK);
      close_req.deviation = 100;
      close_req.magic = 6416;
      close_req.comment = "native-probe-xauusd-close";
      close_req.type_filling = ORDER_FILLING_IOC;
      close_req.type_time = ORDER_TIME_GTC;
      bool cok = OrderSend(close_req, close_res);
      PrintFormat("NATIVE_PROBE_XAUUSD_CLOSE ticket=%I64u ok=%d ret=%u deal=%I64u order=%I64u", ticket, cok, close_res.retcode, close_res.deal, close_res.order);
      Sleep(1000);
   }
   Sleep(30000);
}
