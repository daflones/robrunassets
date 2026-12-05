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
| Game.GameModel | 136122888 |
| Game.Battle.BattleModel | 136714424 |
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
| BattleCharacterEntityModel | 136670752 |
| BattleCharacterClientModel | 136666592 |
| PlayerSexEntityViewUpdater | 135848712 |
| EosGlobalModel | 135901472 |
| CinemachineCore | 136233272 |
| InventoryItemDescriptions | 136888104 |
| WeaponDescriptions | 136548384 |
| UnityEngine.Transform | 136117648 |
| UnityEngine.Camera | 135849928 |
| UnityEngine.GameObject | 136123696 |

## Cadeia raiz deterministica (sem heap scan)

```
UnityEntry (MonoBehaviour)         _game          @0x28
Game                               <GameModel>    @0xD8   (NAO 0xD0 — mudou no build novo)
GameModel                          _battleModel   @0x10   (null no lobby)
                                     _realmModel   @0x18
                                     UserData      @0xA0
BattleModel                        <BattleEntitiesModel> @0x90
                                     PlayerRotationInput  @0x40
                                     PlayerMovementInput @0x48
                                     BattleInput          @0x50
                                     AimTargetModel       @0x198
                                     CharacterSlots       @0x248
                                     VehiclesModel        @0x338
                                     BattleCameraModel    @0x358
                                     CharactersInVehicles @0x398
                                     PartyMemberAccess    @0x448
                                     VisibleRobbers       @0x5B0
                                     RegularGridModel     @0x440
                                     LocationHits         @0xD0
                                     CharactersShots      @0xD8
                                     CharactersMelee      @0xE0
```

`chain <Game addr>` no Scout resolve tudo isso de uma vez.

## WorldEntitiesModel — mapa completo de dicionarios (build novo)

Camada gravavel (Dictionary<int,T>):
`_battleCharacters@0x18 _loots@0x38 _vehicleLoots@0x40 _vehicles@0x58
_cargos@0xC8 ... _vehicleLootInventories@0x170 _plotVehicleTrunks@0x1E8
_furnitureLoots@0x220 _furnitureLootInventories@0x230 _buildingLoots@0x238
_builderLootInventories@0x248 _plotLoots@0x2F0`

Camada publica (ReadOnly.Dictionary<T> — wrapper, ver rdm_models@0x10):
`<Loots>@0x4A0 <VehicleLoots>@0x4A8 <VehicleTrunks>@0x510 <Shelvings>@0x580
<LootInventories>@0x5F0 <VehicleLootInventories>~0x600 <PlotVehicleTrunks>@0x670
<FurnitureLoots>@0x6A0 <FurnitureLootInventories>@0x6B0 <BuildingLoots>@0x6B8
<BuilderLootInventories>@0x6C8 <PlotLoots>@0x770 <StorageByInventory>@0x820
<PlotContainerByInventory>@0x828` + dezenas de outros (ver dump.cs linhas ~350-484
da secao WorldEntitiesModel: security panels, workbenches, buyers, NPCs,
alarms, plots, containers, cash, barricadas, cabines, decorators).

## Fontes externas mapeadas (varredura)

- `InsideExploit/rob-run-sdk` — dump.cs + script.json por build (11 builds)
- `noverifylol/rob-run-sdk` — export machine-readable: offsets.txt,
  fields.csv, classes.csv, methods.csv, sdk.json, sdk/*.hpp (C++17)
- `vavadabablo/rob-run-offsets` — Offsets.h/offsets.json curado (330 offsets:
  armas/spread/recoil, camera Cinemachine, loot, inventario, party, GC heap)
  + snapshots versionados por data + api/offsets.json. Vendored em reference/
- `alp1x/rob-run-sdk-docs` — docs navegavel do SDK
- CheatGlobal (forum TR) — cadeia raiz (confere; GameModel e @0xD8 nao 0xD0)
- UC: thread structs/offsets (1953 replies), releases externos,
  fonte DMA, thread "EAC emulator"
- Patreon NullSyntax — internal pago c/ dumper de offsets em runtime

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
