#include "pch.h"
#include "FilterWnd.h"

#include <imgui_internal.h>

#include <sniffer/gui/util.h>
#include <sniffer/Language.h>

#include <sniffer/filter/comparers.h>
#include <sniffer/filter/FilterSelector.h>
#include <sniffer/filter/FilterGroup.h>
#include <sniffer/filter/FilterManager.h>
namespace sniffer::gui
{

	static void DrawFilterComparer(filter::comparer::AnyKey* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		if (ImGui::InputText(_L("Key"), &comparer->key))
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterComparer(filter::comparer::AnyValue* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		if (ImGui::InputText(_L("Value"), &comparer->value))
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static bool InputTextLast(const char* label, std::string* str)
	{
		ImGuiContext& g = *GImGui;
		const ImGuiStyle& style = g.Style;

		const ImVec2 label_size = ImGui::CalcTextSize(label, NULL, true);
		const ImVec2 frame_size = ImGui::CalcItemSize(ImVec2(-1, 0), 0.0f, label_size.y + style.FramePadding.y * 2.0f); // Arbitrary default of 8 lines high for multi-line
		const ImVec2 total_size = ImVec2(frame_size.x - (label_size.x > 0.0f ? style.ItemInnerSpacing.x + label_size.x : 0.0f), frame_size.y);

		ImGui::PushItemWidth(total_size.x);
		bool result = ImGui::InputText(label, str);
		ImGui::PopItemWidth();
		return result;
	}

	static void DrawFilterComparer(filter::comparer::KeyValue* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		bool internalChanged = false;
		internalChanged |= ComboEnum("## KeyCT", &comparer->keyCT, &comparer->keyCTs); ImGui::SameLine();
		internalChanged |= InputTextLast(_L("Key"), &comparer->key);

		ImGui::Spacing(); ImGui::SameLine();
		internalChanged |= ComboEnum("## ValueCT", &comparer->valueCT, &comparer->ValueCTs);
		float itemWidth = ImGui::GetItemRectSize().x;
		ImGui::SameLine();
		internalChanged |= InputTextLast(_L("Value"), &comparer->value);

		if (internalChanged)
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterComparer(filter::comparer::PacketID* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		if (ImGui::InputScalar(_L("ID"), ImGuiDataType_S64, &comparer->id))
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterComparer(filter::comparer::PacketName* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		if (ImGui::InputText(_L("Name"), &comparer->name))
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterComparer(filter::comparer::PacketSize* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();

		if (ImGui::InputScalar(_L("Size"), ImGuiDataType_U64, &comparer->size))
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterComparer(filter::comparer::PacketTime* comparer)
	{
		ImGui::PushID(comparer);

		ImGui::Spacing(); ImGui::SameLine();
		bool timeChanged = ImGui::InputText(_L("Time"), &comparer->time);
		if (timeChanged)
			comparer->ParseTime();

		if (comparer->IsInvalid())
			ImGui::TextColored({ 0.88f, 0.08f, 0.11f, 1.0f }, _L("Invalid time value.\nDD/MM/YYYY hh:mm:ss"));

		if (timeChanged)
			comparer->ChangedEvent(comparer); // Bad design! TO DO: Replace with getter/setter.

		ImGui::PopID();
	}

	static void DrawFilterContainer(filter::FilterSelector* selector, bool* removed = nullptr)
	{
		ImGui::PushID(selector);

		auto comparerType = selector->GetComparerType();
		if (ComboEnum("## ComparerType", &comparerType))
			selector->SetComparerType(comparerType);

		auto comparer = selector->GetCurrentComparer();

		auto compareType = comparer->GetCompareType();
		auto& compareTypes = comparer->GetCompareTypes();
		if (!compareTypes.empty() && (ImGui::SameLine(), ComboEnum("## CompareType", &compareType, &compareTypes)))
			comparer->SetCompareType(compareType);


		if (selector->IsRemovable() && removed != nullptr && (ImGui::SameLine(), ImGui::Button(_L("Remove"))))
			*removed = true;

		switch (comparerType)
		{
		case filter::FilterSelector::ComparerType::AnyKey:
			DrawFilterComparer(reinterpret_cast<filter::comparer::AnyKey*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::AnyValue:
			DrawFilterComparer(reinterpret_cast<filter::comparer::AnyValue*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::KeyValue:
			DrawFilterComparer(reinterpret_cast<filter::comparer::KeyValue*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::Name:
			DrawFilterComparer(reinterpret_cast<filter::comparer::PacketName*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::Size:
			DrawFilterComparer(reinterpret_cast<filter::comparer::PacketSize*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::Time:
			DrawFilterComparer(reinterpret_cast<filter::comparer::PacketTime*>(comparer));
			break;
		case filter::FilterSelector::ComparerType::UID:
			DrawFilterComparer(reinterpret_cast<filter::comparer::PacketID*>(comparer));
			break;
		default:
			throw std::logic_error("Unsupported comparer type for drawing.");
		}

		ImGui::PopID();
	}

	// Lua filter support removed

	static void DrawFilterContainer(filter::FilterGroup* filter, bool* removed = nullptr)
	{
		ImGui::PushID(filter);

		bool enabled = filter->IsEnabled();
		bool enableChanged = false;
		bool groupOpened = ImGui::BeginSelectableGroupPanel(_L("Group"), enabled, enableChanged, true, ImVec2(-1.0f, 0.0f), "## Enabled");

		if (enableChanged)
			filter->SetEnabled(enabled);

		ImGui::NextGroupPanelHeaderItem({ GetMaxEnumWidth<filter::FilterGroup::Rule>(), ImGui::GetFrameHeight() });

		auto rule = filter->GetRule();
		if (ComboEnum("## Rule", &rule))
			filter->SetRule(rule);

		if (filter->IsRemovable() && removed != nullptr)
		{
			const char* text = _L("Remove");
			ImGui::NextGroupPanelHeaderItem(ImGui::CalcButtonSize(text), true);
			*removed = ImGui::Button(text);
		}

		if (groupOpened)
		{
			if (!enabled)
				ImGui::BeginDisabled();

			filter::IFilterContainer* removeFilter = nullptr;
			for (auto& [filterType, container] : filter->GetFilters())
			{
				bool filterRemoved = false;
				switch (filterType)
				{
				case filter::FilterGroup::FilterType::Group:
					DrawFilterContainer(reinterpret_cast<filter::FilterGroup*>(container), &filterRemoved);
					break;
				case filter::FilterGroup::FilterType::Selector:
					DrawFilterContainer(reinterpret_cast<filter::FilterSelector*>(container), &filterRemoved);
					break;
				}

				if (filterRemoved)
					removeFilter = container;
			}

			if (removeFilter != nullptr)
				filter->RemoveFilter(removeFilter);

			if (ImGui::Button(_L("+ Group"), ImVec2(70, 0)))
				filter->AddFilter(new filter::FilterGroup());

			ImGui::SameLine();

			if (ImGui::Button(_L("+ Filter"), ImVec2(70, 0)))
				filter->AddFilter(new filter::FilterSelector());

			ImGui::SameLine();

			// "+ Lua" removed

			if (!enabled)
				ImGui::EndDisabled();
		}
		ImGui::EndSelectableGroupPanel();

		ImGui::PopID();
	}

	static void DrawIntermediateGroup()
	{
		if (ImGui::BeginGroupPanel(_L("Intermediate"), true))
		{
			bool isIntermediateEnabled = filter::FilterManager::IsIntermediateGroupEnabled();
			if (ImGui::Checkbox(_L("Enabled"), &isIntermediateEnabled))
				filter::FilterManager::SetIntermediateGroupEnabled(isIntermediateEnabled);
			ImGui::SameLine();
			HelpMarker(_L("If enabled, context menu filters will be added to the intermediate group, if not - to the main."));

			bool isOverrideEnabled = filter::FilterManager::IsOverrideModeEnabled();
			if (ImGui::Checkbox(_L("Override mode"), &isOverrideEnabled))
				filter::FilterManager::SetOverrideModeEnabled(isOverrideEnabled);
			ImGui::SameLine();
			HelpMarker(_L("The intermediate filter will override the main filter if it's not empty."));

			auto& intermediateGroup = filter::FilterManager::GetIntermediateFilter();
			auto disabled = !isIntermediateEnabled || intermediateGroup.IsEmpty();
			if (disabled)
				ImGui::BeginDisabled();

			if (ImGui::Button(_L("Move to main")))
				filter::FilterManager::MoveToUserGroup();

			ImGui::SameLine();

			if (ImGui::Button(_L("Clear")))
				intermediateGroup.Clear();

			if (ImGui::TreeNode(_L("Filter")))
			{
				DrawFilterContainer(&intermediateGroup);
				ImGui::TreePop();
			}

			if (disabled)
				ImGui::EndDisabled();
		}
		ImGui::EndGroupPanel();
	}

	static void DrawUserGroup()
	{
		DrawProfiler(_L("Profiles"), filter::FilterManager::GetUserFilterProfiler(), 200.0f);
		DrawFilterContainer(&filter::FilterManager::GetUserFilter());

		if (ImGui::Button(_L("Apply")))
			filter::FilterManager::ApplyUserGroup();
	}

	void FilterWnd::Draw()
	{
		DrawIntermediateGroup();
		DrawUserGroup();
	}

	sniffer::gui::FilterWnd& FilterWnd::instance()
	{
		static FilterWnd instance;
		return instance;
	}

	FilterWnd::FilterWnd() { }

	sniffer::gui::WndInfo& FilterWnd::GetInfo()
	{
		static WndInfo info = { "Packet filter", true };
		return info;
	}
}
