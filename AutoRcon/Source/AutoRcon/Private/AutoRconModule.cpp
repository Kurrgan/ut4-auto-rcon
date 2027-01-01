// AutoRcon: gives rcon to listed admins when they join, by calling the game's own ServerRconAuth for them.
//
// Runs only on a Linux dedicated server (hub lobby or match server). It adds no classes, assets or network traffic, so
// players need nothing. Who is an admin is decided in Rules.h from Mod.ini, which is read again at every join.

#include "CoreMinimal.h"
#include "Modules/ModuleManager.h"
#include "Misc/FileHelper.h"
#include "Misc/Paths.h"
#include "UObject/UnrealType.h"
#include "Rules.h"

DECLARE_LOG_CATEGORY_EXTERN(LogAutoRcon, Log, All);
DEFINE_LOG_CATEGORY(LogAutoRcon);

// Engine names this module links to. Declared here because the Engine headers cannot be built without Epic's header
// tool; the build checks that the server exports every one of them.
class AGameModeBase;
class APlayerController;
class UEngine;

class FGameModeEvents
{
public:
	class FGameModePostLoginEvent : public TBaseMulticastDelegate<void, AGameModeBase*, APlayerController*> {};
	static FGameModePostLoginEvent GameModePostLoginEvent;
};
extern UEngine* GEngine;
void Actor_ProcessEvent(UObject* Actor, UFunction* Function, void* Parameters) __asm__("_ZN6AActor12ProcessEventEP9UFunctionPv");
FString UniqueNetId_ToString(const void* UniqueNetIdWrapper) __asm__("_ZNK19FUniqueNetIdWrapper8ToStringEv");

namespace
{
	// UNetConnection::RequestURL is not reflected. Its place comes from the debug info of the official server 3525360
	// (libUE4Server-Engine-Linux-Shipping.so), as do the places of the reflected members around it, which are compared
	// with the running server before the first use.
	const int32 RequestURLOffset = 0x198;
	const int32 MaxPacketOffset = 0x98;
	const int32 PlayerIdOffset = 0x150;
	const int32 NetConnectionSize = 0x336a8;

	template <typename T> const T* Member(const UObject* Object, const TCHAR* Name, UClass* PropertyClass)
	{
		UProperty* Property = Object ? Object->GetClass()->FindPropertyByName(FName(Name)) : nullptr;
		return Property && Property->IsA(PropertyClass) ? Property->ContainerPtrToValuePtr<T>(Object) : nullptr;
	}

	UObject* ObjectMember(const UObject* Object, const TCHAR* Name)
	{
		UObject* const* Value = Member<UObject*>(Object, Name, UObjectProperty::StaticClass());
		return Value ? *Value : nullptr;
	}

	FString StringMember(const UObject* Object, const TCHAR* Name)
	{
		const FString* Value = Member<FString>(Object, Name, UStrProperty::StaticClass());
		return Value ? *Value : FString();
	}

	bool BoolMember(const UObject* Object, const TCHAR* Name)
	{
		UBoolProperty* Property = Object ? Cast<UBoolProperty>(Object->GetClass()->FindPropertyByName(FName(Name))) : nullptr;
		return Property && Property->GetPropertyValue_InContainer(Object);
	}

	Rules::FSpan Span(const FString& Text) { return Rules::FSpan(*Text, Text.Len()); }

	// The account ID the player logged in with, not UTPlayerState.StatsID, which a client can set to anything later.
	FString LoginId(const UObject* PlayerState)
	{
		const void* Id = Member<void>(PlayerState, TEXT("UniqueId"), UStructProperty::StaticClass());
		const FString Text = Id ? UniqueNetId_ToString(Id) : FString();
		return Text == TEXT("INVALID") ? FString() : Text;
	}
}

class FAutoRconModule : public IModuleInterface
{
public:
	virtual void StartupModule() override
	{
		static_assert(sizeof(FString) == 16, "FString layout");
		PostLoginHandle = FGameModeEvents::GameModePostLoginEvent.AddRaw(this, &FAutoRconModule::OnPostLogin);
		UE_LOG(LogAutoRcon, Log, TEXT("AutoRcon 0.1.0 loaded"));
	}

	virtual void ShutdownModule() override
	{
		FGameModeEvents::GameModePostLoginEvent.Remove(PostLoginHandle);
	}

private:
	FDelegateHandle PostLoginHandle;
	UClass* ConnectionClass = nullptr;
	bool bChecked = false;

	// True if this server lays out UNetConnection as the official one does. Checked once; if not, nothing is granted.
	bool ServerIsKnown()
	{
		if (!bChecked)
		{
			bChecked = true;
			UClass* Class = Cast<UClass>(StaticFindObject(UClass::StaticClass(), nullptr, TEXT("/Script/Engine.NetConnection")));
			const UProperty* MaxPacket = Class ? Class->FindPropertyByName(TEXT("MaxPacket")) : nullptr;
			const UProperty* PlayerId = Class ? Class->FindPropertyByName(TEXT("PlayerId")) : nullptr;
			if (MaxPacket && MaxPacket->GetOffset_ForInternal() == MaxPacketOffset
				&& PlayerId && PlayerId->GetOffset_ForInternal() == PlayerIdOffset && Class->GetPropertiesSize() == NetConnectionSize)
			{
				ConnectionClass = Class;
			}
			else
			{
				UE_LOG(LogAutoRcon, Error, TEXT("this server's NetConnection is not the one of build 3525360; AutoRcon is off"));
			}
		}
		return ConnectionClass != nullptr;
	}

	static FString JoinAddress(const UObject* Connection)
	{
		// Checked as an array first: a wrong guess about the layout must not become a bad read.
		struct FRaw { const TCHAR* Data; int32 Num; int32 Max; };
		const FRaw& Raw = *reinterpret_cast<const FRaw*>(reinterpret_cast<const uint8*>(Connection) + RequestURLOffset);
		if (!Raw.Data || Raw.Num < 2 || Raw.Num > 8192 || Raw.Max < Raw.Num || Raw.Data[Raw.Num - 1] != 0)
		{
			return FString();
		}
		return FString(Raw.Data);
	}

	void OnPostLogin(AGameModeBase*, APlayerController* NewPlayer)
	{
		UObject* Player = reinterpret_cast<UObject*>(NewPlayer);
		if (!Player || !ServerIsKnown())
		{
			return;
		}
		UObject* Connection = ObjectMember(Player, TEXT("NetConnection"));
		UObject* PlayerState = ObjectMember(Player, TEXT("PlayerState"));
		if (!Connection || !Connection->IsA(ConnectionClass) || !PlayerState)
		{
			return;
		}

		TArray<uint8> File;
		const FString Path = FPaths::GeneratedConfigDir() + TEXT("Mod.ini");
		FFileHelper::LoadFileToArray(File, *Path, FILEREAD_Silent);
		const FString Address = JoinAddress(Connection);
		const Rules::FSpan Key = Rules::KeyFromUrl(Span(Address));
		const FString Id = LoginId(PlayerState);
		const Rules::FDecision Decision = Rules::Decide(File.GetData(), File.Num(), Span(Id), Key);

		const FString PlayerName = StringMember(PlayerState, TEXT("PlayerName"));
		if (Decision.Mode == Rules::EMode::None)
		{
			UE_LOG(LogAutoRcon, Warning, TEXT("no [AutoRcon] section with a valid AuthMode in %s; nobody gets rcon"), *Path);
		}
		if (Decision.BadLines)
		{
			UE_LOG(LogAutoRcon, Warning, TEXT("%d Admin line(s) in Mod.ini skipped; expected Admin=<name>,<account id>,<sha256 of key>%s"), Decision.BadLines,
				Decision.Mode == Rules::EMode::Both ? TEXT(" with both filled in, because AuthMode=Both") : TEXT(""));
		}
		if (Decision.Match == Rules::EMatch::No)
		{
			UE_LOG(LogAutoRcon, Log, TEXT("%s: no match (%s, %s)"), *PlayerName, Key.Len ? TEXT("sent a key") : TEXT("no key"),
				Id.IsEmpty() ? TEXT("no account") : TEXT("has an account"));
			return;
		}
		GrantRcon(Player, PlayerState, PlayerName, Decision);
	}

	static void GrantRcon(UObject* Player, UObject* PlayerState, const FString& PlayerName, const Rules::FDecision& Decision)
	{
		const TCHAR* const How = Decision.Match == Rules::EMatch::Both ? TEXT("account ID and key")
			: Decision.Match == Rules::EMatch::Key ? TEXT("key") : TEXT("account ID");
		if (BoolMember(PlayerState, TEXT("bIsRconAdmin")))
		{
			return;
		}
		UObject* Engine = reinterpret_cast<UObject*>(GEngine);
		FString Password = StringMember(Engine, TEXT("RconPassword"));
		if (Password.IsEmpty() && Engine)
		{
			Password = StringMember(Engine->GetClass()->GetDefaultObject(), TEXT("RconPassword"));
		}
		UFunction* Auth = Player->FindFunction(TEXT("ServerRconAuth"));
		UStrProperty* Parameter = Auth ? Cast<UStrProperty>(Auth->FindPropertyByName(TEXT("Password"))) : nullptr;
		if (Password.IsEmpty() || !Parameter || Auth->ParmsSize != sizeof(FString))
		{
			UE_LOG(LogAutoRcon, Warning, TEXT("%s matches admin %s (%s), but %s"), *PlayerName, Decision.Name, How,
				Password.IsEmpty() ? TEXT("the server has no RconPassword") : TEXT("ServerRconAuth is not as expected"));
			return;
		}
		Actor_ProcessEvent(Player, Auth, &Password);
		if (BoolMember(PlayerState, TEXT("bIsRconAdmin")))
		{
			UE_LOG(LogAutoRcon, Log, TEXT("%s has rcon as admin %s (%s)"), *PlayerName, Decision.Name, How);
		}
		else
		{
			UE_LOG(LogAutoRcon, Warning, TEXT("%s matches admin %s (%s), but the game did not grant rcon"), *PlayerName, Decision.Name, How);
		}
	}
};

IMPLEMENT_MODULE(FAutoRconModule, AutoRcon)
