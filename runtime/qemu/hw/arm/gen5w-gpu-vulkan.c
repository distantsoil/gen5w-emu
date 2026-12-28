/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Windows Vulkan lowering of the same Bifrost compute subset as Metal. */
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gen5w-gpu-metal.h"
#include "gen5w-gpu-vulkan-spirv.h"

struct GPUMetal {
    HMODULE library;
    VkInstance instance;
    VkPhysicalDevice physical;
    VkDevice device;
    VkQueue queue;
    uint32_t queue_family;
    VkCommandPool commands;
    VkCommandBuffer command;
    VkFence fence;
    VkDescriptorPool descriptors;
    VkDescriptorSetLayout clear_layout, draw_layout, shade_layout;
    VkPipelineLayout clear_pipe_layout, draw_pipe_layout, shade_pipe_layout;
    VkPipeline clear_pipe, draw_pipe, shade_pipe;
    VkDescriptorSet clear_set, draw_set, shade_set;
    VkBuffer image, input, clear_row;
    VkDeviceMemory image_mem, input_mem, clear_mem;
    void *image_map, *input_map, *clear_map;
    size_t image_size, input_size, clear_size;
    uint32_t clear_color;
    uint8_t *clear_host;
    bool last_cached, clear_cached;
};

#define VK_FN(name) static PFN_##name name
VK_FN(vkGetInstanceProcAddr);
VK_FN(vkCreateInstance);
VK_FN(vkDestroyInstance);
VK_FN(vkEnumeratePhysicalDevices);
VK_FN(vkGetPhysicalDeviceQueueFamilyProperties);
VK_FN(vkGetPhysicalDeviceMemoryProperties);
VK_FN(vkGetPhysicalDeviceFeatures2);
VK_FN(vkCreateDevice);
VK_FN(vkDestroyDevice);
VK_FN(vkGetDeviceProcAddr);
VK_FN(vkGetDeviceQueue);
VK_FN(vkCreateBuffer);
VK_FN(vkDestroyBuffer);
VK_FN(vkGetBufferMemoryRequirements);
VK_FN(vkAllocateMemory);
VK_FN(vkFreeMemory);
VK_FN(vkBindBufferMemory);
VK_FN(vkMapMemory);
VK_FN(vkCreateShaderModule);
VK_FN(vkDestroyShaderModule);
VK_FN(vkCreateDescriptorSetLayout);
VK_FN(vkDestroyDescriptorSetLayout);
VK_FN(vkCreatePipelineLayout);
VK_FN(vkDestroyPipelineLayout);
VK_FN(vkCreateComputePipelines);
VK_FN(vkDestroyPipeline);
VK_FN(vkCreateDescriptorPool);
VK_FN(vkDestroyDescriptorPool);
VK_FN(vkAllocateDescriptorSets);
VK_FN(vkUpdateDescriptorSets);
VK_FN(vkCreateCommandPool);
VK_FN(vkDestroyCommandPool);
VK_FN(vkAllocateCommandBuffers);
VK_FN(vkBeginCommandBuffer);
VK_FN(vkEndCommandBuffer);
VK_FN(vkCmdBindPipeline);
VK_FN(vkCmdBindDescriptorSets);
VK_FN(vkCmdDispatch);
VK_FN(vkCmdPipelineBarrier);
VK_FN(vkQueueSubmit);
VK_FN(vkWaitForFences);
VK_FN(vkResetFences);
VK_FN(vkResetCommandBuffer);
VK_FN(vkCreateFence);
VK_FN(vkDestroyFence);
#undef VK_FN

static uint32_t find_memory(GPUMetal *metal, uint32_t bits)
{
    VkPhysicalDeviceMemoryProperties props;
    vkGetPhysicalDeviceMemoryProperties(metal->physical, &props);
    const VkMemoryPropertyFlags need =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uint32_t cached_local = UINT32_MAX, cached = UINT32_MAX, fallback = UINT32_MAX;
    for (uint32_t i = 0; i < props.memoryTypeCount; i++) {
        VkMemoryPropertyFlags flags = props.memoryTypes[i].propertyFlags;
        if (!(bits & (1u << i)) || (flags & need) != need) {
            continue;
        }
        bool local = flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
        bool host_cached = flags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
        if (local && !host_cached) {
            continue;
        }
        if (host_cached) {
            if (local) {
                if (cached_local == UINT32_MAX) {
                    cached_local = i;
                }
            } else if (cached == UINT32_MAX) {
                cached = i;
            }
        } else if (fallback == UINT32_MAX) {
            fallback = i;
        }
    }
    uint32_t type = cached_local != UINT32_MAX ? cached_local :
                    cached != UINT32_MAX ? cached : fallback;
    metal->last_cached = type != UINT32_MAX &&
                         (props.memoryTypes[type].propertyFlags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    return type;
}

static bool gpu_metal_buffer(GPUMetal *metal, VkBuffer *buffer, VkDeviceMemory *memory,
                             void **map, size_t *have, size_t size)
{
    if (*have >= size && *map) {
        return true;
    }
    if (*buffer) {
        vkDestroyBuffer(metal->device, *buffer, NULL);
        vkFreeMemory(metal->device, *memory, NULL);
        *buffer = VK_NULL_HANDLE;
        *memory = VK_NULL_HANDLE;
        *map = NULL;
        *have = 0;
    }
    VkBufferCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = size,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
    };
    if (vkCreateBuffer(metal->device, &info, NULL, buffer) != VK_SUCCESS) {
        return false;
    }
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(metal->device, *buffer, &req);
    uint32_t type = find_memory(metal, req.memoryTypeBits);
    if (type == UINT32_MAX) {
        return false;
    }
    VkMemoryAllocateInfo alloc = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size,
        .memoryTypeIndex = type,
    };
    if (vkAllocateMemory(metal->device, &alloc, NULL, memory) != VK_SUCCESS ||
        vkBindBufferMemory(metal->device, *buffer, *memory, 0) != VK_SUCCESS ||
        vkMapMemory(metal->device, *memory, 0, size, 0, map) != VK_SUCCESS) {
        return false;
    }
    *have = size;
    if (buffer == &metal->clear_row) {
        metal->clear_cached = metal->last_cached;
    }
    return true;
}

static VkShaderModule load_shader(GPUMetal *metal, const uint32_t *words, uint32_t count)
{
    VkShaderModuleCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = count * 4,
        .pCode = words,
    };
    VkShaderModule module = VK_NULL_HANDLE;
    return vkCreateShaderModule(metal->device, &info, NULL, &module) == VK_SUCCESS ? module : VK_NULL_HANDLE;
}

static bool make_layout(GPUMetal *metal, uint32_t count, const VkDescriptorType *types,
                        VkDescriptorSetLayout *layout)
{
    VkDescriptorSetLayoutBinding bindings[10];
    for (uint32_t i = 0; i < count; i++) {
        bindings[i] = (VkDescriptorSetLayoutBinding){
            .binding = i,
            .descriptorType = types[i],
            .descriptorCount = 1,
            .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
        };
    }
    VkDescriptorSetLayoutCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = count,
        .pBindings = bindings,
    };
    return vkCreateDescriptorSetLayout(metal->device, &info, NULL, layout) == VK_SUCCESS;
}

static bool make_pipeline(GPUMetal *metal, VkDescriptorSetLayout layout, VkPipelineLayout *pipe_layout,
                          VkPipeline *pipeline, const uint32_t *words, uint32_t count)
{
    VkPipelineLayoutCreateInfo layout_info = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1,
        .pSetLayouts = &layout,
    };
    if (vkCreatePipelineLayout(metal->device, &layout_info, NULL, pipe_layout) != VK_SUCCESS) {
        return false;
    }
    VkShaderModule module = load_shader(metal, words, count);
    if (!module) {
        return false;
    }
    VkComputePipelineCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            .stage = VK_SHADER_STAGE_COMPUTE_BIT,
            .module = module,
            .pName = "main",
        },
        .layout = *pipe_layout,
    };
    VkResult result = vkCreateComputePipelines(metal->device, VK_NULL_HANDLE, 1, &info, NULL, pipeline);
    vkDestroyShaderModule(metal->device, module, NULL);
    return result == VK_SUCCESS;
}

static void write_buffer(GPUMetal *metal, VkDescriptorSet set, uint32_t binding,
                         VkDescriptorType type, VkBuffer buffer, size_t size)
{
    VkDescriptorBufferInfo info = { .buffer = buffer, .offset = 0, .range = size ? size : VK_WHOLE_SIZE };
    VkWriteDescriptorSet write = {
        .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
        .dstSet = set,
        .dstBinding = binding,
        .descriptorCount = 1,
        .descriptorType = type,
        .pBufferInfo = &info,
    };
    vkUpdateDescriptorSets(metal->device, 1, &write, 0, NULL);
}

static bool submit(GPUMetal *metal, VkPipeline pipeline, VkPipelineLayout layout,
                   VkDescriptorSet set, uint32_t x, uint32_t y)
{
    if (vkResetCommandBuffer(metal->command, 0) != VK_SUCCESS) {
        return false;
    }
    VkCommandBufferBeginInfo begin = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(metal->command, &begin) != VK_SUCCESS) {
        return false;
    }
    vkCmdBindPipeline(metal->command, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
    vkCmdBindDescriptorSets(metal->command, VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &set, 0, NULL);
    vkCmdDispatch(metal->command, x, y, 1);
    VkMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_HOST_READ_BIT,
    };
    vkCmdPipelineBarrier(metal->command, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                         VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &barrier, 0, NULL, 0, NULL);
    if (vkEndCommandBuffer(metal->command) != VK_SUCCESS) {
        return false;
    }
    VkSubmitInfo submit_info = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &metal->command,
    };
    return vkQueueSubmit(metal->queue, 1, &submit_info, metal->fence) == VK_SUCCESS &&
           vkWaitForFences(metal->device, 1, &metal->fence, VK_TRUE, UINT64_MAX) == VK_SUCCESS &&
           vkResetFences(metal->device, 1, &metal->fence) == VK_SUCCESS;
}

void gpu_metal_destroy(GPUMetal *metal)
{
    if (!metal) {
        return;
    }
    if (metal->device) {
        if (metal->clear_pipe) { vkDestroyPipeline(metal->device, metal->clear_pipe, NULL); }
        if (metal->draw_pipe) { vkDestroyPipeline(metal->device, metal->draw_pipe, NULL); }
        if (metal->shade_pipe) { vkDestroyPipeline(metal->device, metal->shade_pipe, NULL); }
        if (metal->clear_pipe_layout) { vkDestroyPipelineLayout(metal->device, metal->clear_pipe_layout, NULL); }
        if (metal->draw_pipe_layout) { vkDestroyPipelineLayout(metal->device, metal->draw_pipe_layout, NULL); }
        if (metal->shade_pipe_layout) { vkDestroyPipelineLayout(metal->device, metal->shade_pipe_layout, NULL); }
        if (metal->clear_layout) { vkDestroyDescriptorSetLayout(metal->device, metal->clear_layout, NULL); }
        if (metal->draw_layout) { vkDestroyDescriptorSetLayout(metal->device, metal->draw_layout, NULL); }
        if (metal->shade_layout) { vkDestroyDescriptorSetLayout(metal->device, metal->shade_layout, NULL); }
        if (metal->descriptors) { vkDestroyDescriptorPool(metal->device, metal->descriptors, NULL); }
        if (metal->image) { vkDestroyBuffer(metal->device, metal->image, NULL); }
        if (metal->input) { vkDestroyBuffer(metal->device, metal->input, NULL); }
        if (metal->clear_row) { vkDestroyBuffer(metal->device, metal->clear_row, NULL); }
        if (metal->image_mem) { vkFreeMemory(metal->device, metal->image_mem, NULL); }
        if (metal->input_mem) { vkFreeMemory(metal->device, metal->input_mem, NULL); }
        if (metal->clear_mem) { vkFreeMemory(metal->device, metal->clear_mem, NULL); }
        if (metal->fence) { vkDestroyFence(metal->device, metal->fence, NULL); }
        if (metal->commands) { vkDestroyCommandPool(metal->device, metal->commands, NULL); }
        vkDestroyDevice(metal->device, NULL);
    }
    if (metal->instance) {
        vkDestroyInstance(metal->instance, NULL);
    }
    if (metal->library) {
        FreeLibrary(metal->library);
    }
    free(metal->clear_host);
    free(metal);
}

GPUMetal *gpu_metal_create(void)
{
    GPUMetal *metal = calloc(1, sizeof(*metal));
    if (!metal) {
        return NULL;
    }
    metal->library = LoadLibraryA("vulkan-1.dll");
    if (!metal->library) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    vkGetInstanceProcAddr = (PFN_vkGetInstanceProcAddr)GetProcAddress(metal->library, "vkGetInstanceProcAddr");
    if (!vkGetInstanceProcAddr) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    vkCreateInstance = (PFN_vkCreateInstance)vkGetInstanceProcAddr(NULL, "vkCreateInstance");
    VkApplicationInfo app = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .apiVersion = VK_API_VERSION_1_1,
    };
    VkInstanceCreateInfo instance = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app,
    };
    if (!vkCreateInstance || vkCreateInstance(&instance, NULL, &metal->instance) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
#define LOAD_INSTANCE(name) name = (PFN_##name)vkGetInstanceProcAddr(metal->instance, #name)
    LOAD_INSTANCE(vkDestroyInstance);
    LOAD_INSTANCE(vkEnumeratePhysicalDevices);
    LOAD_INSTANCE(vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD_INSTANCE(vkGetPhysicalDeviceMemoryProperties);
    LOAD_INSTANCE(vkGetPhysicalDeviceFeatures2);
    LOAD_INSTANCE(vkCreateDevice);
    LOAD_INSTANCE(vkGetDeviceProcAddr);
#undef LOAD_INSTANCE
    uint32_t count = 0;
    vkEnumeratePhysicalDevices(metal->instance, &count, NULL);
    VkPhysicalDevice devices[8];
    if (!count || count > 8) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    vkEnumeratePhysicalDevices(metal->instance, &count, devices);
    metal->physical = devices[0];
    for (uint32_t i = 0; i < count; i++) {
        VkPhysicalDeviceProperties props;
        PFN_vkGetPhysicalDeviceProperties get_props =
            (PFN_vkGetPhysicalDeviceProperties)vkGetInstanceProcAddr(metal->instance, "vkGetPhysicalDeviceProperties");
        get_props(devices[i], &props);
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) {
            metal->physical = devices[i];
            break;
        }
    }
    VkPhysicalDeviceScalarBlockLayoutFeatures scalar = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SCALAR_BLOCK_LAYOUT_FEATURES,
    };
    VkPhysicalDeviceFeatures2 features = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
        .pNext = &scalar,
    };
    vkGetPhysicalDeviceFeatures2(metal->physical, &features);
    if (!scalar.scalarBlockLayout || !features.features.shaderInt64) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    scalar.scalarBlockLayout = VK_TRUE;
    VkPhysicalDeviceFeatures enabled = { .shaderInt64 = VK_TRUE };
    uint32_t families = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(metal->physical, &families, NULL);
    VkQueueFamilyProperties queues[16];
    if (!families || families > 16) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    vkGetPhysicalDeviceQueueFamilyProperties(metal->physical, &families, queues);
    metal->queue_family = UINT32_MAX;
    for (uint32_t i = 0; i < families; i++) {
        if (queues[i].queueFlags & VK_QUEUE_COMPUTE_BIT) {
            metal->queue_family = i;
            break;
        }
    }
    if (metal->queue_family == UINT32_MAX) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    float priority = 1.0f;
    VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = metal->queue_family,
        .queueCount = 1,
        .pQueuePriorities = &priority,
    };
    VkDeviceCreateInfo device = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .pNext = &scalar,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &queue,
        .pEnabledFeatures = &enabled,
    };
    if (vkCreateDevice(metal->physical, &device, NULL, &metal->device) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
#define LOAD_DEVICE(name) name = (PFN_##name)vkGetDeviceProcAddr(metal->device, #name)
    LOAD_DEVICE(vkDestroyDevice);
    LOAD_DEVICE(vkGetDeviceQueue);
    LOAD_DEVICE(vkCreateBuffer);
    LOAD_DEVICE(vkDestroyBuffer);
    LOAD_DEVICE(vkGetBufferMemoryRequirements);
    LOAD_DEVICE(vkAllocateMemory);
    LOAD_DEVICE(vkFreeMemory);
    LOAD_DEVICE(vkBindBufferMemory);
    LOAD_DEVICE(vkMapMemory);
    LOAD_DEVICE(vkCreateShaderModule);
    LOAD_DEVICE(vkDestroyShaderModule);
    LOAD_DEVICE(vkCreateDescriptorSetLayout);
    LOAD_DEVICE(vkDestroyDescriptorSetLayout);
    LOAD_DEVICE(vkCreatePipelineLayout);
    LOAD_DEVICE(vkDestroyPipelineLayout);
    LOAD_DEVICE(vkCreateComputePipelines);
    LOAD_DEVICE(vkDestroyPipeline);
    LOAD_DEVICE(vkCreateDescriptorPool);
    LOAD_DEVICE(vkDestroyDescriptorPool);
    LOAD_DEVICE(vkAllocateDescriptorSets);
    LOAD_DEVICE(vkUpdateDescriptorSets);
    LOAD_DEVICE(vkCreateCommandPool);
    LOAD_DEVICE(vkDestroyCommandPool);
    LOAD_DEVICE(vkAllocateCommandBuffers);
    LOAD_DEVICE(vkBeginCommandBuffer);
    LOAD_DEVICE(vkEndCommandBuffer);
    LOAD_DEVICE(vkCmdBindPipeline);
    LOAD_DEVICE(vkCmdBindDescriptorSets);
    LOAD_DEVICE(vkCmdDispatch);
    LOAD_DEVICE(vkCmdPipelineBarrier);
    LOAD_DEVICE(vkQueueSubmit);
    LOAD_DEVICE(vkWaitForFences);
    LOAD_DEVICE(vkResetFences);
    LOAD_DEVICE(vkResetCommandBuffer);
    LOAD_DEVICE(vkCreateFence);
    LOAD_DEVICE(vkDestroyFence);
#undef LOAD_DEVICE
    vkGetDeviceQueue(metal->device, metal->queue_family, 0, &metal->queue);
    VkDescriptorPoolSize sizes[] = {
        { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 24 },
        { VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 8 },
    };
    VkDescriptorPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = 3,
        .poolSizeCount = 2,
        .pPoolSizes = sizes,
    };
    VkCommandPoolCreateInfo commands = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        .queueFamilyIndex = metal->queue_family,
    };
    VkFenceCreateInfo fence = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    const VkDescriptorType clear_types[] = {
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
    };
    const VkDescriptorType draw_types[] = {
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
    };
    const VkDescriptorType shade_types[] = {
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
    };
    if (vkCreateDescriptorPool(metal->device, &pool, NULL, &metal->descriptors) != VK_SUCCESS ||
        vkCreateCommandPool(metal->device, &commands, NULL, &metal->commands) != VK_SUCCESS ||
        vkCreateFence(metal->device, &fence, NULL, &metal->fence) != VK_SUCCESS ||
        !make_layout(metal, 2, clear_types, &metal->clear_layout) ||
        !make_layout(metal, 7, draw_types, &metal->draw_layout) ||
        !make_layout(metal, 10, shade_types, &metal->shade_layout) ||
        !make_pipeline(metal, metal->clear_layout, &metal->clear_pipe_layout, &metal->clear_pipe,
                       gpu_vulkan_clear_spirv, gpu_vulkan_clear_spirv_words) ||
        !make_pipeline(metal, metal->draw_layout, &metal->draw_pipe_layout, &metal->draw_pipe,
                       gpu_vulkan_draw_spirv, gpu_vulkan_draw_spirv_words) ||
        !make_pipeline(metal, metal->shade_layout, &metal->shade_pipe_layout, &metal->shade_pipe,
                       gpu_vulkan_shade_spirv, gpu_vulkan_shade_spirv_words)) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    VkDescriptorSetAllocateInfo alloc = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = metal->descriptors,
        .descriptorSetCount = 1,
    };
    alloc.pSetLayouts = &metal->clear_layout;
    if (vkAllocateDescriptorSets(metal->device, &alloc, &metal->clear_set) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    alloc.pSetLayouts = &metal->draw_layout;
    if (vkAllocateDescriptorSets(metal->device, &alloc, &metal->draw_set) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    alloc.pSetLayouts = &metal->shade_layout;
    if (vkAllocateDescriptorSets(metal->device, &alloc, &metal->shade_set) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    VkCommandBufferAllocateInfo command = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = metal->commands,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1,
    };
    if (vkAllocateCommandBuffers(metal->device, &command, &metal->command) != VK_SUCCESS) {
        gpu_metal_destroy(metal);
        return NULL;
    }
    return metal;
}

uint8_t *gpu_metal_clear_row(GPUMetal *metal, uint32_t color, size_t size)
{
    uint8_t *row = metal->clear_cached ? metal->clear_map : metal->clear_host;
    if (metal->clear_size < size || metal->clear_color != color || !row) {
        metal->clear_size = 0;
        if (!gpu_metal_buffer(metal, &metal->clear_row, &metal->clear_mem, &metal->clear_map,
                              &metal->clear_size, size)) {
            return NULL;
        }
        write_buffer(metal, metal->clear_set, 0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, metal->clear_row, size);
        /* Color is uploaded through a tiny uniform packed at the start of input. */
        if (!gpu_metal_buffer(metal, &metal->input, &metal->input_mem, &metal->input_map,
                              &metal->input_size, 256)) {
            return NULL;
        }
        uint32_t clear_uniform[2] = { color, (uint32_t)(size / 4) };
        memcpy(metal->input_map, clear_uniform, sizeof(clear_uniform));
        write_buffer(metal, metal->clear_set, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, metal->input, 256);
        if (!submit(metal, metal->clear_pipe, metal->clear_pipe_layout, metal->clear_set,
                    (uint32_t)((size / 4 + 63) / 64), 1)) {
            return NULL;
        }
        if (metal->clear_cached) {
            free(metal->clear_host);
            metal->clear_host = NULL;
            row = metal->clear_map;
        } else {
            free(metal->clear_host);
            metal->clear_host = malloc(size);
            if (!metal->clear_host) {
                return NULL;
            }
            memcpy(metal->clear_host, metal->clear_map, size);
            row = metal->clear_host;
        }
        metal->clear_color = color;
        metal->clear_size = size;
    }
    return row;
}

static bool copy_rows(uint8_t *dst, size_t dst_stride, const uint8_t *src, size_t src_stride,
                      unsigned width, unsigned height)
{
    for (unsigned y = 0; y < height; y++) {
        memcpy(dst + y * dst_stride, src + y * src_stride, width * 4);
    }
    return true;
}

bool gpu_metal_draw(GPUMetal *metal, const GPUMetalDraw *draw,
                   uint8_t *image, size_t stride,
                   const uint8_t *texture, size_t texture_size,
                   const uint32_t *axes, size_t axes_size,
                   const void *tiles, const uint32_t *lookup, uint32_t *pixels)
{
    size_t row_size = draw->width * 4;
    size_t image_size = row_size * draw->height;
    size_t lookup_size = draw->mode == GPU_METAL_PREMULTIPLIED ? 1024 : 4096;
    if (!gpu_metal_buffer(metal, &metal->image, &metal->image_mem, &metal->image_map,
                          &metal->image_size, image_size)) {
        return false;
    }
    copy_rows(metal->image_map, row_size, image, stride, draw->width, draw->height);
    /* Uniforms live in their own mapped buffers so scalar layout stays simple. */
    static VkBuffer draw_uniform, stats_buf, texture_buf, axes_buf, tiles_buf, lookup_buf;
    static VkDeviceMemory draw_mem, stats_mem, texture_mem, axes_mem, tiles_mem, lookup_mem;
    static void *draw_map, *stats_map, *texture_map, *axes_map, *tiles_map, *lookup_map;
    static size_t draw_have, stats_have, texture_have, axes_have, tiles_have, lookup_have;
    if (!gpu_metal_buffer(metal, &draw_uniform, &draw_mem, &draw_map, &draw_have, 512) ||
        !gpu_metal_buffer(metal, &stats_buf, &stats_mem, &stats_map, &stats_have, 256) ||
        !gpu_metal_buffer(metal, &texture_buf, &texture_mem, &texture_map, &texture_have,
                          texture_size ? texture_size : 4) ||
        !gpu_metal_buffer(metal, &axes_buf, &axes_mem, &axes_map, &axes_have, axes_size ? axes_size : 4) ||
        !gpu_metal_buffer(metal, &tiles_buf, &tiles_mem, &tiles_map, &tiles_have, tiles ? 8192 : 4) ||
        !gpu_metal_buffer(metal, &lookup_buf, &lookup_mem, &lookup_map, &lookup_have,
                          lookup ? lookup_size : 4)) {
        return false;
    }
    memcpy(draw_map, draw, sizeof(*draw));
    memset(stats_map, 0, 8);
    if (texture && texture_size) { memcpy(texture_map, texture, texture_size); }
    if (axes && axes_size) { memcpy(axes_map, axes, axes_size); }
    if (tiles) { memcpy(tiles_map, tiles, 8192); }
    if (lookup) { memcpy(lookup_map, lookup, lookup_size); }
    write_buffer(metal, metal->draw_set, 0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, metal->image, image_size);
    write_buffer(metal, metal->draw_set, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, draw_uniform, 512);
    write_buffer(metal, metal->draw_set, 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, texture_buf,
                 texture_size ? texture_size : 4);
    write_buffer(metal, metal->draw_set, 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, axes_buf,
                 axes_size ? axes_size : 4);
    write_buffer(metal, metal->draw_set, 4, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, tiles_buf, tiles ? 8192 : 4);
    write_buffer(metal, metal->draw_set, 5, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, lookup_buf,
                 lookup ? lookup_size : 4);
    write_buffer(metal, metal->draw_set, 6, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, stats_buf, 256);
    if (!submit(metal, metal->draw_pipe, metal->draw_pipe_layout, metal->draw_set,
                (draw->width + 31) / 32, (draw->height + 3) / 4) ||
        ((uint32_t *)stats_map)[1]) {
        return false;
    }
    copy_rows(image, stride, metal->image_map, row_size, draw->width, draw->height);
    *pixels = ((uint32_t *)stats_map)[0];
    return true;
}

bool gpu_metal_shade(GPUMetal *metal, const GPUMetalDraw *draw,
                    const GPUMetalFragment *fragment, const GPUMetalFragmentOp *ops,
                    const uint32_t *constants, unsigned constant_count,
                    const uint8_t *texture[2], const uint32_t *varyings, size_t varying_count,
                    const GPUMetalTriangle *triangles, const void *tiles,
                    uint8_t *image, size_t stride, uint32_t *pixels)
{
    size_t row_size = draw->width * 4;
    size_t image_size = row_size * draw->height;
    size_t texture_size[2];
    for (unsigned i = 0; i < 2; i++) {
        texture_size[i] = (size_t)fragment->texture[i].width * fragment->texture[i].height * 4;
    }
    size_t packed = texture_size[0] + texture_size[1];
    static VkBuffer draw_uniform, fragment_uniform, stats_buf, texture_buf, varying_buf;
    static VkBuffer tiles_buf, ops_buf, constants_buf, triangles_buf;
    static VkDeviceMemory draw_mem, fragment_mem, stats_mem, texture_mem, varying_mem;
    static VkDeviceMemory tiles_mem, ops_mem, constants_mem, triangles_mem;
    static void *draw_map, *fragment_map, *stats_map, *texture_map, *varying_map;
    static void *tiles_map, *ops_map, *constants_map, *triangles_map;
    static size_t draw_have, fragment_have, stats_have, texture_have, varying_have;
    static size_t tiles_have, ops_have, constants_have, triangles_have;
    size_t ops_size = fragment->op_count * sizeof(*ops);
    size_t constants_size = constant_count * sizeof(*constants);
    size_t triangles_size = (draw->count ? draw->count : 1) * sizeof(*triangles);
    size_t varying_size = varying_count * sizeof(*varyings);
    if (!gpu_metal_buffer(metal, &metal->image, &metal->image_mem, &metal->image_map,
                          &metal->image_size, image_size) ||
        !gpu_metal_buffer(metal, &draw_uniform, &draw_mem, &draw_map, &draw_have, 512) ||
        !gpu_metal_buffer(metal, &fragment_uniform, &fragment_mem, &fragment_map, &fragment_have,
                          512) ||
        !gpu_metal_buffer(metal, &stats_buf, &stats_mem, &stats_map, &stats_have, 256) ||
        !gpu_metal_buffer(metal, &texture_buf, &texture_mem, &texture_map, &texture_have,
                          packed ? packed : 4) ||
        !gpu_metal_buffer(metal, &varying_buf, &varying_mem, &varying_map, &varying_have,
                          varying_size ? varying_size : 4) ||
        !gpu_metal_buffer(metal, &tiles_buf, &tiles_mem, &tiles_map, &tiles_have, tiles ? 8192 : 4) ||
        !gpu_metal_buffer(metal, &ops_buf, &ops_mem, &ops_map, &ops_have, ops_size ? ops_size : 4) ||
        !gpu_metal_buffer(metal, &constants_buf, &constants_mem, &constants_map, &constants_have,
                          constants_size ? constants_size : 4) ||
        !gpu_metal_buffer(metal, &triangles_buf, &triangles_mem, &triangles_map, &triangles_have,
                          triangles_size)) {
        return false;
    }
    copy_rows(metal->image_map, row_size, image, stride, draw->width, draw->height);
    memcpy(draw_map, draw, sizeof(*draw));
    memcpy(fragment_map, fragment, sizeof(*fragment));
    memset(stats_map, 0, 8);
    if (texture_size[0] && texture[0]) { memcpy(texture_map, texture[0], texture_size[0]); }
    if (texture_size[1] && texture[1]) {
        memcpy((uint8_t *)texture_map + texture_size[0], texture[1], texture_size[1]);
    }
    if (varying_size) { memcpy(varying_map, varyings, varying_size); }
    if (tiles) { memcpy(tiles_map, tiles, 8192); }
    if (ops_size) { memcpy(ops_map, ops, ops_size); }
    if (constants_size) { memcpy(constants_map, constants, constants_size); }
    if (draw->count) { memcpy(triangles_map, triangles, draw->count * sizeof(*triangles)); }
    write_buffer(metal, metal->shade_set, 0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, metal->image, image_size);
    write_buffer(metal, metal->shade_set, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, draw_uniform, 512);
    write_buffer(metal, metal->shade_set, 2, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, texture_buf, packed ? packed : 4);
    write_buffer(metal, metal->shade_set, 3, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, varying_buf,
                 varying_size ? varying_size : 4);
    write_buffer(metal, metal->shade_set, 4, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, tiles_buf, tiles ? 8192 : 4);
    write_buffer(metal, metal->shade_set, 5, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, fragment_uniform, 512);
    write_buffer(metal, metal->shade_set, 6, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, stats_buf, 256);
    write_buffer(metal, metal->shade_set, 7, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, ops_buf, ops_size ? ops_size : 4);
    write_buffer(metal, metal->shade_set, 8, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, constants_buf,
                 constants_size ? constants_size : 4);
    write_buffer(metal, metal->shade_set, 9, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, triangles_buf, triangles_size);
    if (!submit(metal, metal->shade_pipe, metal->shade_pipe_layout, metal->shade_set,
                (draw->width + 31) / 32, (draw->height + 3) / 4) ||
        ((uint32_t *)stats_map)[1]) {
        return false;
    }
    copy_rows(image, stride, metal->image_map, row_size, draw->width, draw->height);
    *pixels = ((uint32_t *)stats_map)[0];
    return true;
}

GPUMetalProgram *gpu_metal_get_program(GPUMetal *metal, const void *clauses, size_t size,
                                      uint32_t preload, uint32_t state,
                                      GPUMetalLowerProgram lower, const void *opaque)
{
    (void)metal; (void)clauses; (void)size; (void)preload; (void)state; (void)lower; (void)opaque;
    return NULL;
}

const GPUMetalProgramCode *gpu_metal_program_code(const GPUMetalProgram *program)
{
    (void)program;
    return NULL;
}

bool gpu_metal_render(GPUMetal *metal, const GPUMetalRender *draw,
                     const GPUMetalVertex *vertices, unsigned count,
                     const uint32_t *spans, size_t span_count,
                     const uint32_t *axes, size_t axis_count,
                     const uint8_t *texture, uint8_t *image, size_t stride,
                     GPUMetalProgram *program, const uint32_t *constants,
                     uint32_t expected_pixels)
{
    (void)metal; (void)draw; (void)vertices; (void)count; (void)spans; (void)span_count;
    (void)axes; (void)axis_count; (void)texture; (void)image; (void)stride;
    (void)program; (void)constants; (void)expected_pixels;
    return false;
}
