#include <pch.h>
#include "Language.h"
#include <cheat-base/ResourceLoader.h>

namespace sniffer
{
	static const std::vector<std::string> s_SupportedLanguages = { "en_us", "zh_cn" };

	Language::Language()
	{
		m_AvailableLanguages = s_SupportedLanguages;
		m_CurrentLanguage = "en_us";
		LoadLanguage(m_CurrentLanguage);
	}

	Language& Language::instance()
	{
		static Language instance;
		return instance;
	}

	void Language::SetLanguage(const std::string& langCode)
	{
		if (m_CurrentLanguage == langCode)
			return;

		LoadLanguage(langCode);
		m_CurrentLanguage = langCode;
	}

	const char* Language::Get(const char* key) const
	{
		auto it = m_Translations.find(key);
		if (it != m_Translations.end())
			return it->second.c_str();
		return key;
	}

	const char* Language::Get(const std::string& key) const
	{
		return Get(key.c_str());
	}

	const std::vector<std::string>& Language::GetAvailableLanguages() const
	{
		return m_AvailableLanguages;
	}

	const std::string& Language::GetCurrentLanguage() const
	{
		return m_CurrentLanguage;
	}

	void Language::LoadLanguage(const std::string& langCode)
	{
		m_Translations.clear();

		std::string resourceName = "LANG_" + langCode;
		std::transform(resourceName.begin(), resourceName.end(), resourceName.begin(), ::toupper);

		std::string jsonStr = ResourceLoader::Load(resourceName.c_str(), RT_RCDATA);
		if (jsonStr.empty())
		{
			LOG_WARNING("Failed to load language resource: %s", resourceName.c_str());
			return;
		}

		try
		{
			auto json = nlohmann::json::parse(jsonStr);
			for (auto it = json.begin(); it != json.end(); ++it)
			{
				m_Translations[it.key()] = it.value().get<std::string>();
			}
		}
		catch (const std::exception& e)
		{
			LOG_ERROR("Failed to parse language resource %s: %s", resourceName.c_str(), e.what());
		}
	}
}
