import { configureStore } from "node_modules/@reduxjs/toolkit/dist/redux-toolkit.modern.mjs";
import { createApi } from "node_modules/@reduxjs/toolkit/dist/query/rtk-query.modern.mjs";

// Same shape as src/api/signalingServerApi.ts + src/api/webrtc/index.ts:
// mutations declared with queryFn, dispatched with endpoint.initiate(args),
// never .reset() and never { track: false }.
const api = createApi({
  reducerPath: "webrtcApi",
  baseQuery: async () => ({ data: undefined }),
  endpoints: (b) => ({
    sendMessage: b.mutation<undefined, { content: unknown }>({
      queryFn: () => ({ data: undefined }),
    }),
  }),
});
const store = configureStore({
  devTools: false,
  reducer: { [api.reducerPath]: api.reducer },
  middleware: (g) => g({ serializableCheck: false, immutableCheck: false }).concat(api.middleware),
});

const run = async (n: number) => {
  const t0 = performance.now();
  for (let i = 0; i < n; i++)
    await store.dispatch(api.endpoints.sendMessage.initiate({ content: { type: "pong", i } }));
  return performance.now() - t0;
};
let total = 0;
for (const batch of [1000, 4000, 15000, 20000]) {
  const ms = await run(batch);
  total += batch;
  const entries = Object.keys((store.getState() as any).webrtcApi.mutations).length;
  console.log(`dispatched ${total} mutations -> retained cache entries: ${entries}; last batch ${batch} took ${ms.toFixed(0)} ms (${(ms / batch * 1000).toFixed(0)} us/dispatch)`);
}
const sample = Object.values((store.getState() as any).webrtcApi.mutations)[0];
console.log("sample entry:", JSON.stringify(sample));
