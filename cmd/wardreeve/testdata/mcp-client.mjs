// The official client of the Model Context Protocol signs in: it learns everything from the address of the API.
// Run by TestMCPClient in a directory where @modelcontextprotocol/client is installed. It writes one JSON object per line and reads one.
import { createInterface } from 'node:readline/promises'
import { pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'

const { auth } = await import(pathToFileURL(createRequire(process.cwd() + '/').resolve('@modelcontextprotocol/client')).href.replace(/\.cjs$/, '.mjs'))
const [serverUrl, clientMetadataUrl, redirect] = process.argv.slice(2)
const say = x => console.log(JSON.stringify(x))
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const hear = async () => JSON.parse((await lines.next()).value)

let info, tokens, verifier, to
const provider = {
  clientMetadataUrl,
  redirectUrl: redirect,
  clientMetadata: { client_name: 'Assistant', redirect_uris: [redirect], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' },
  state: () => 'st',
  clientInformation: () => info,
  saveClientInformation: x => { info = x },
  tokens: () => tokens,
  saveTokens: x => { tokens = x },
  redirectToAuthorization: x => { to = x.href },
  saveCodeVerifier: x => { verifier = x },
  codeVerifier: () => verifier,
}
say({ result: await auth(provider, { serverUrl }), to, client: info?.client_id })
const back = await hear()
say({ result: await auth(provider, { serverUrl, authorizationCode: back.code, iss: back.iss }), tokens })
await hear()
const old = tokens.access_token
say({ result: await auth(provider, { serverUrl }), tokens, renewed: tokens.access_token !== old })
process.exit()
