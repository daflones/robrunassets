# C4pt0r ROB RUN — Mapa de offsets e arquitetura

Builds de referência: dump `27096853` (robrun_dump.cs) e dump UC mais novo
(ucsdk/dump.cs). **Todos os field offsets abaixo são IDÊNTICOS nos dois builds** —
só os TypeDefIndex mudaram (metadata reordenado).

## Leitura de memória

- Scout usa `OpenProcess(VM_READ|QUERY)` + RPM — funciona apenas em processo
  **não protegido** (launch direto do exe, sem bootstrapper EAC).
- Com `EasyAntiCheat_EOSSys` ativo, todo OpenProcess sai sem VM_READ (err=5).
- `launch` no Scout spawna `ROB RUN.exe` suspenso e abre handle antes do boot.
- `steam_appid.txt` (appid 4262460) na pasta do jogo resolve SteamAPI.Init.
- Bloqueio restante: `EosOptions.HasAntiCheat` (GameConfigDto, serializado em
  `globalgamemanagers.assets` / bundle scriptableobjects) — flipar = bypass,
  não documentado aqui.

## IL2CPP — resolução de klass

`Il2CppClass*` = `*(GameAssembly_base + RVA)` onde RVA vem do `script.json`
(InsideExploit/rob-run-sdk) — slots de ScriptMetadata. Se o build mudar,
extrair RVAs novos do script.json do build correspondente.

| Classe | RVA (build 27096853) |
|---|---|
| Game.Game | 136118848 |
| Game.Battle.BattleEntitiesModel | 136698624 |
| WorldEntitiesModel | 136589128 |
| BattleCharacterModel | 136675744 |
| PlayerEntityModel | 135819336 |
| TransformModel | 136120880 |
| CharacterTransformModel | 136185896 |
| HealthModel | 136238352 |
| CarModel | 135904600 |
| HelicopterModel | 135898896 |
| VehicleModel | 136417824 |
| BattleEntitiesUpdater | 136699872 |
| UnityEngine.Transform | 136117648 |
| UnityEngine.Camera | 135849928 |
| UnityEngine.GameObject | 136123696 |

## Lado SIM (modelos)

```
BattleEntitiesModel
  _models            Dictionary<int,IEntityModel>  @0x50
  _worldEntitiesModel                          @0x60
  <Player>           PlayerEntityModel          @0xD0
  _timeModel                                     @0xB8
  _playerBattleModel                             @0x18

WorldEntitiesModel
  _battleCharacters  Dictionary<int,BattleCharacterModel> @0x18
  _loots             Dictionary<int,ILootModel>          @0x38
  _vehicles          Dictionary<int,VehicleModel>        @0x58

BattleCharacterModel
  Transform          ITransformModel   @0x58
  IsDead             IPrimitiveModel<bool>   @0xF0
  Nickname           IPrimitiveModel<string> @0x1C0
  Role               IPrimitiveModel<PlayerRoleDescription> @0x210
  InVehicle                                    @0x1D0
  HasArmor                                     @0x1B8
  ReplicatedTransform                          @0x60
  LastPosition                                 @0x68

CharacterTransformModel (posicao direta, sem indirecao)
  X/Y/Z floats @0x10/0x14/0x18 ; Yaw @0x20

TransformModel (fallback): _x/_y/_z IPrimitiveData @0x10/0x18/0x20,
  _rx/_ry/_rz @0x28/0x30/0x38
```

Dictionary<int,T> (referencia): entries@+0x18, count@+0x20;
array data @entries+0x20, Entry stride 24 = {hash:i32, next:i32, key:i32, pad, value:ptr@16}.
Slot livre tem hashCode < 0.

## Lado RENDER (views/bones)

```
BattleEntitiesUpdater
  _characterEntityViews  Dictionary<int,BattleCharacterEntityView> @0x110
  _carEntityViews                                 @0x118
  _helicopterEntityViews                          @0x120

BattleCharacterEntityView (MonoBehaviour)
  <HeadPosition>            Transform @0xE8   (osso da cabeca)
  <SpineAdaptationManualBehavior> @0xF8  -> _boneTarget Transform @+0x28
  <NeckAdaptationManualBehavior>    @0x100 -> _boneTarget @+0x28
  <HeadAdaptationManualBehavior>    @0x108 -> _boneTarget @+0x28
  <AnimationView> @0x28  <WithWeaponAnimationView> @0x30

UnityEngine.Transform (wrapper managed)
  m_CachedPtr @0x10 -> objeto nativo

Transform nativo (hierarquia)
  +0x28 -> TransformHierarchy
  hier+0x18 -> TRS matrices (stride 48: pos3f, quat4f, scale3f, pad)
  hier+0x20 -> parent indices (i32)
  hier+0x30 -> node pointers
  hier+0x38 -> count (i32)
  native+0x30 -> proprio indice na hierarquia

World pos = compose TRS subindo a cadeia de parents a partir do node.
```

## Camera / view-projection

Cadeia fast-path (confirmada pelo RRDMA/UC):
`PlayerSexEntityViewUpdater -> _battleScreenView -> <Camera>k__BackingField`
depois `UnityEngine.Camera managed -> native cam @+0x10`.
VP matrix: offsets achados por scan no objeto nativo da camera
(ver camdump do RRDMA). Fallback: BFS no grafo de objetos a partir do updater.

## Anti-cheat (mapa, nao bypass)

- EasyAntiCheat_EOS (kernel driver EasyAntiCheat_EOSSys) — stripa VM_READ.
- EOS AntiCheat client: `EOS_AntiCheatClient_*` (EOSSDK-Win64-Shipping.dll).
- `EosGlobalModel.HasAntiCheat @0x10`, `EosAntiCheatModel` (fila de msgs,
  SessionActive @0x19, SecurityViolationDetails @0x20).
- Server-side: `AntiCheatBattleUpdater`, `ICheatModel`, realm requirements
  (SecureBoot/TPM) — validacao no servidor tambem existe.
- Env var EOS: `EOS_USE_ANTICHEATCLIENTNULL=1` -> NullClient (passa init,
  falha em ModuleNotLoaded).

## Ferramentas de diagnostico do RRDMA (referencia)

`--findcam` (camera por rotacao de yaw), `--findbones` (skeleton via _bones/
HeadPosition/hierarquia), `--dumpteams`, `--dumpcam`, `--dumpskel`,
`--dumptimer`, `--calibsens`, `--aim`. Cache em *.txt (klass_cache,
fieldoff_cache, entity_cache, view_cache, unity_cam_cache).
