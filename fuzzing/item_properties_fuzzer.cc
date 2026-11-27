/*
 * HEIF codec.
 * Copyright (c) 2026 Google LLC
 *
 * This file is part of libheif.
 *
 * libheif is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation, either version 3 of
 * the License, or (at your option) any later version.
 *
 * libheif is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with libheif.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Fuzz harness for the item-property and region surfaces that no existing
 * target reaches.  Overlap analysis against api_fuzzer (20261126 coverage):
 * heif_properties.cc is 27/616 lines covered, heif_regions.cc 30/500 and
 * region.cc 220/441.  api_fuzzer only counts transformation properties,
 * reads colour profiles, and reads polygon points + inline mask data.
 *
 * This harness adds:
 *   - full property association sweeps: heif_item_get_properties_of_type()
 *     (all types), heif_item_get_property_type(), user-description read,
 *     *raw property* read (heif_item_get_property_raw_size()/raw_data()),
 *     UUID extended type, extended language, and the per-value
 *     transformation getters (imir/irot/clap).
 *   - the property WRITE direction on a parsed context:
 *     heif_item_add_property_user_description(),
 *     heif_item_add_raw_property() with fuzzed fourcc + payload,
 *     heif_item_set_item_name(), heif_item_set_property_extended_language(),
 *     followed by a re-sweep so the added properties are parsed back.
 *   - the region getters api_fuzzer lacks: point / rectangle / ellipse /
 *     polyline coordinates, referenced-mask IDs and the transformed
 *     variants that apply the item's transformative properties.
 *
 * Threat model: property and region payloads are attacker-controlled box
 * data (ISO 23001-17 metadata, region geometries incl. binary masks).  The
 * library must parse, associate and re-serialise them without memory
 * corruption, and applications add properties to files parsed from
 * untrusted input.
 *
 * Seeds: the corpus carries 'rgan' region items (all seven geometry types,
 * incl. inline and referenced masks) and files with udes/uuid/elng/clap
 * properties; no production corpus contains those, so plain fuzzing cannot
 * reach the parse paths (gates: 'rgan' item type + iref 'cdsc'/'mask'
 * semantics + region record structure, libheif context.cc region reading).
 */

#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "libheif/heif.h"
#include "libheif/heif_items.h"
#include "libheif/heif_properties.h"
#include "libheif/heif_regions.h"

namespace {

constexpr size_t kMaxRawPropertySize = 64 * 1024;
constexpr int kMaxItems = 24;
constexpr int kMaxProperties = 64;
constexpr int kMaxRegionsPerItem = 32;

// Reads every property associated to the item and interprets the ones with
// dedicated getters.  `image_width`/`image_height` feed the clap calculation.
void sweep_properties(const heif_context* ctx, heif_item_id item_id, int image_width,
                      int image_height)
{
  heif_property_id props[kMaxProperties];
  int n = heif_item_get_properties_of_type(ctx, item_id, heif_item_property_type_invalid,
                                           props, kMaxProperties);
  for (int i = 0; i < n && i < kMaxProperties; i++) {
    switch (heif_item_get_property_type(ctx, item_id, props[i])) {
      case heif_item_property_type_user_description: {
        heif_property_user_description* udes = nullptr;
        if (heif_item_get_property_user_description(ctx, item_id, props[i], &udes).code ==
                heif_error_Ok &&
            udes) {
          (void)udes->lang;
          (void)udes->name;
          (void)udes->description;
          (void)udes->tags;
          heif_property_user_description_release(udes);
        }
        break;
      }
      case heif_item_property_type_transform_mirror:
        (void)heif_item_get_property_transform_mirror(ctx, item_id, props[i]);
        break;
      case heif_item_property_type_transform_rotation:
        (void)heif_item_get_property_transform_rotation_ccw(ctx, item_id, props[i]);
        break;
      case heif_item_property_type_transform_crop: {
        int left = 0, top = 0, right = 0, bottom = 0;
        heif_item_get_property_transform_crop_borders(ctx, item_id, props[i], image_width,
                                                      image_height, &left, &top, &right,
                                                      &bottom);
        break;
      }
      case heif_item_property_type_uuid: {
        uint8_t uuid[16];
        (void)heif_item_get_property_uuid_type(ctx, item_id, props[i], uuid);
        break;
      }
      case heif_item_property_type_extended_language: {
        char* lang = nullptr;
        if (heif_item_get_property_extended_language(ctx, item_id, &lang).code ==
                heif_error_Ok &&
            lang) {
          heif_string_release(lang);
        }
        break;
      }
      default:
        break;
    }

    // Raw property bytes are returned for every property type.
    size_t raw_size = 0;
    if (heif_item_get_property_raw_size(ctx, item_id, props[i], &raw_size).code ==
            heif_error_Ok &&
        raw_size > 0 && raw_size <= kMaxRawPropertySize) {
      std::vector<uint8_t> raw(raw_size);
      (void)heif_item_get_property_raw_data(ctx, item_id, props[i], raw.data());
    }
  }
}

}  // namespace

// Region getters api_fuzzer does not exercise: point / rectangle / ellipse /
// polyline coordinates, referenced masks, and the transformed variants.
static void sweep_regions(heif_context* ctx, const heif_image_handle* handle,
                          heif_item_id image_id)
{
  int nregion_items = heif_image_handle_get_number_of_region_items(handle);
  if (nregion_items <= 0 || nregion_items > 32) {
    return;
  }

  std::vector<heif_item_id> region_ids(static_cast<size_t>(nregion_items));
  heif_image_handle_get_list_of_region_item_ids(handle, region_ids.data(), nregion_items);

  for (int r = 0; r < nregion_items && r < 8; r++) {
    heif_region_item* region_item = nullptr;
    if (heif_context_get_region_item(ctx, region_ids[static_cast<size_t>(r)],
                                     &region_item).code != heif_error_Ok ||
        !region_item) {
      continue;
    }

    uint32_t ref_w = 0, ref_h = 0;
    heif_region_item_get_reference_size(region_item, &ref_w, &ref_h);

    int nregions = heif_region_item_get_number_of_regions(region_item);
    if (nregions > 0 && nregions < kMaxRegionsPerItem) {
      std::vector<heif_region*> regions(static_cast<size_t>(nregions));
      int got = heif_region_item_get_list_of_regions(region_item, regions.data(),
                                                     nregions);
      for (int i = 0; i < got && i < kMaxRegionsPerItem; i++) {
        heif_region* region = regions[static_cast<size_t>(i)];
        switch (heif_region_get_type(region)) {
          case heif_region_type_point: {
            int32_t x = 0, y = 0;
            double tx = 0, ty = 0;
            (void)heif_region_get_point(region, &x, &y);
            (void)heif_region_get_point_transformed(region, image_id, &tx, &ty);
            break;
          }
          case heif_region_type_rectangle: {
            int32_t l = 0, t = 0;
            uint32_t rw = 0, rh = 0;
            double tl = 0, tt = 0, tr = 0, tb = 0;
            (void)heif_region_get_rectangle(region, &l, &t, &rw, &rh);
            (void)heif_region_get_rectangle_transformed(region, image_id, &tl, &tt,
                                                        &tr, &tb);
            break;
          }
          case heif_region_type_ellipse: {
            int32_t x = 0, y = 0;
            uint32_t rx = 0, ry = 0;
            double tx = 0, ty = 0, trx = 0, try_ = 0;
            (void)heif_region_get_ellipse(region, &x, &y, &rx, &ry);
            (void)heif_region_get_ellipse_transformed(region, image_id, &tx, &ty,
                                                      &trx, &try_);
            break;
          }
          case heif_region_type_polyline: {
            int npts = heif_region_get_polyline_num_points(region);
            if (npts > 0 && npts < 1024) {
              std::vector<int32_t> pts(static_cast<size_t>(npts) * 2);
              (void)heif_region_get_polyline_points(region, pts.data());
            }
            break;
          }
          case heif_region_type_referenced_mask: {
            int32_t x = 0, y = 0;
            uint32_t w = 0, h = 0;
            heif_item_id mask_id = 0;
            (void)heif_region_get_referenced_mask_ID(region, &x, &y, &w, &h, &mask_id);
            heif_image* mask_image = nullptr;
            if (heif_region_get_mask_image(region, &x, &y, &w, &h, &mask_image).code ==
                    heif_error_Ok &&
                mask_image) {
              heif_image_release(mask_image);
            }
            break;
          }
          case heif_region_type_polygon: {
            int npts = heif_region_get_polygon_num_points(region);
            if (npts > 0 && npts < 1024) {
              std::vector<int32_t> pts(static_cast<size_t>(npts) * 2);
              (void)heif_region_get_polygon_points(region, pts.data());
            }
            break;
          }
          default:
            break;
        }
      }
      heif_region_release_many(regions.data(), got);
    }
    heif_region_item_release(region_item);
  }
}

// Extracts a bounded, NUL-terminated string from the payload.
static std::vector<char> payload_string(const std::vector<uint8_t>& payload, size_t offset,
                                        size_t max_len)
{
  std::vector<char> out;
  size_t len = std::min(max_len, payload.size() > offset ? payload.size() - offset : 0);
  out.reserve(len + 1);
  for (size_t i = 0; i < len; i++) {
    char c = static_cast<char>(payload[offset + i]);
    if (c == '\0') {
      break;
    }
    out.push_back(c);
  }
  out.push_back('\0');
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size < 12 || size > 1024 * 1024) {
    return 0;
  }

  FuzzedDataProvider fdp(data, size);
  const bool add_udes = fdp.ConsumeBool();
  const bool add_raw = fdp.ConsumeBool();
  const bool set_names = fdp.ConsumeBool();
  std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();

  heif_context* ctx = heif_context_alloc();
  if (!ctx) {
    return 0;
  }

  // Same bounds as api_fuzzer: the parsed file is untrusted, keep allocations
  // inside the fuzzer's memory budget.
  heif_security_limits* limits = heif_context_get_security_limits(ctx);
  limits->max_memory_block_size = 32 * 1024 * 1024;
  limits->max_total_memory = 128 * 1024 * 1024;
  limits->max_image_size_pixels = 512 * 512;

  if (heif_context_read_from_memory(ctx, payload.data(), payload.size(), nullptr).code !=
      heif_error_Ok) {
    heif_context_free(ctx);
    return 0;
  }

  // Primary image: sweep its properties with the real image dimensions (the
  // clap calculation needs them) and its region items.
  heif_image_handle* primary = nullptr;
  int image_width = 0, image_height = 0;
  heif_item_id primary_id = 0;
  if (heif_context_get_primary_image_handle(ctx, &primary).code == heif_error_Ok &&
      primary) {
    image_width = heif_image_handle_get_width(primary);
    image_height = heif_image_handle_get_height(primary);
    primary_id = heif_image_handle_get_item_id(primary);
  }

  // --- property write direction (in-memory on the parsed context) ---
  if (primary_id != 0) {
    if (add_udes) {
      heif_property_user_description udes;
      udes.version = 1;
      std::vector<char> lang = payload_string(payload, 0, 16);
      std::vector<char> name = payload_string(payload, 16, 32);
      std::vector<char> desc = payload_string(payload, 48, 128);
      std::vector<char> tags = payload_string(payload, 176, 32);
      udes.lang = lang.data();
      udes.name = name.data();
      udes.description = desc.data();
      udes.tags = tags.data();
      heif_property_id out_id = 0;
      if (heif_item_add_property_user_description(ctx, primary_id, &udes, &out_id).code ==
          heif_error_Ok) {
        // Parse the added property back out of the association.
        heif_property_user_description* got = nullptr;
        if (heif_item_get_property_user_description(ctx, primary_id, out_id, &got).code ==
                heif_error_Ok &&
            got) {
          heif_property_user_description_release(got);
        }
      }
    }

    if (add_raw && payload.size() >= 8) {
      uint32_t fourcc_type = (static_cast<uint32_t>(payload[0]) << 24) |
                             (static_cast<uint32_t>(payload[1]) << 16) |
                             (static_cast<uint32_t>(payload[2]) << 8) |
                             static_cast<uint32_t>(payload[3]);
      const uint8_t* raw_payload = payload.data() + 4;
      size_t raw_len = std::min(payload.size() - 4, kMaxRawPropertySize);
      heif_property_id out_id = 0;
      if (heif_item_add_raw_property(ctx, primary_id, fourcc_type, nullptr, raw_payload,
                                     raw_len,
                                     (payload[4] & 1) ? 1 : 0,
                                     &out_id).code == heif_error_Ok) {
        size_t raw_size = 0;
        if (heif_item_get_property_raw_size(ctx, primary_id, out_id, &raw_size).code ==
                heif_error_Ok &&
            raw_size > 0 && raw_size <= kMaxRawPropertySize) {
          std::vector<uint8_t> raw(raw_size);
          (void)heif_item_get_property_raw_data(ctx, primary_id, out_id, raw.data());
        }
      }
    }

    if (set_names && payload.size() >= 256) {
      std::vector<char> name = payload_string(payload, 208, 48);
      (void)heif_item_set_item_name(ctx, primary_id, name.data());
      std::vector<char> lang2 = payload_string(payload, 256, 16);
      (void)heif_item_set_property_extended_language(ctx, primary_id, lang2.data(), nullptr);
    }

    // Reference write API: tie the primary item to another existing item.
    int nItems = heif_context_get_number_of_items(ctx);
    if (nItems > 1 && nItems <= 128) {
      std::vector<heif_item_id> ids(static_cast<size_t>(nItems));
      heif_context_get_list_of_item_IDs(ctx, ids.data(), nItems);
      heif_item_id other = 0;
      for (int i = 0; i < nItems; i++) {
        if (ids[static_cast<size_t>(i)] != primary_id) {
          other = ids[static_cast<size_t>(i)];
          break;
        }
      }
      if (other != 0) {
        (void)heif_context_add_item_reference(ctx, heif_fourcc('c', 'd', 's', 'c'), primary_id,
                                              other);
      }
    }
  }

  // --- full read sweep over every item ---
  int nItems2 = heif_context_get_number_of_items(ctx);
  if (nItems2 > 0 && nItems2 <= 128) {
    std::vector<heif_item_id> ids(static_cast<size_t>(nItems2));
    heif_context_get_list_of_item_IDs(ctx, ids.data(), nItems2);
    for (int i = 0; i < nItems2 && i < kMaxItems; i++) {
      sweep_properties(ctx, ids[static_cast<size_t>(i)], image_width, image_height);

      // Item references (read side), bounded to one index per item.
      uint32_t ref_type = 0;
      heif_item_id* refs_to = nullptr;
      size_t nrefs = heif_context_get_item_references(ctx, ids[static_cast<size_t>(i)], 0,
                                                      &ref_type, &refs_to);
      if (refs_to) {
        heif_release_item_references(ctx, &refs_to);
      }
      (void)nrefs;
    }
  }

  if (primary) {
    sweep_regions(ctx, primary, primary_id);
    heif_image_handle_release(primary);
  }

  heif_context_free(ctx);
  return 0;
}
