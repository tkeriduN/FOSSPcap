/*
 * The control device: turns I/O requests into calls to open.c.
 *
 * There is a single device. Which adapter a handle captures on is chosen with
 * FP_IOCTL_BIND and not with the device name, so the device's security
 * descriptor governs every open.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

_Dispatch_type_(IRP_MJ_CREATE)         DRIVER_DISPATCH FpDispatchCreate;
_Dispatch_type_(IRP_MJ_CLEANUP)        DRIVER_DISPATCH FpDispatchCleanup;
_Dispatch_type_(IRP_MJ_CLOSE)          DRIVER_DISPATCH FpDispatchClose;
_Dispatch_type_(IRP_MJ_READ)           DRIVER_DISPATCH FpDispatchRead;
_Dispatch_type_(IRP_MJ_WRITE)          DRIVER_DISPATCH FpDispatchWrite;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL) DRIVER_DISPATCH FpDispatchControl;

static PDEVICE_OBJECT g_FpDevice;
static NDIS_HANDLE    g_FpDeviceHandle;

static NTSTATUS
FpComplete(_In_ PIRP Irp, _In_ NTSTATUS Status, _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

_Use_decl_annotations_
NTSTATUS
FpDispatchCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PFP_OPEN open;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* The device has no namespace: only the device itself can be opened. */
    if (stack->FileObject == NULL ||
        stack->FileObject->FileName.Length != 0 ||
        stack->FileObject->RelatedFileObject != NULL) {
        return FpComplete(Irp, STATUS_OBJECT_NAME_NOT_FOUND, 0);
    }

    status = FpOpenCreate(&open);
    if (NT_SUCCESS(status)) {
        stack->FileObject->FsContext = open;
    }
    return FpComplete(Irp, status, 0);
}

/* The last handle was closed; requests on it may still be running. */
_Use_decl_annotations_
NTSTATUS
FpDispatchCleanup(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFP_OPEN open = (PFP_OPEN)IoGetCurrentIrpStackLocation(Irp)->FileObject->FsContext;

    UNREFERENCED_PARAMETER(DeviceObject);

    FpOpenUnbind(open);
    return FpComplete(Irp, STATUS_SUCCESS, 0);
}

/* No request uses the file object any more. */
_Use_decl_annotations_
NTSTATUS
FpDispatchClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILE_OBJECT file = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    PFP_OPEN open = (PFP_OPEN)file->FsContext;

    UNREFERENCED_PARAMETER(DeviceObject);

    file->FsContext = NULL;
    FpOpenFree(open);
    return FpComplete(Irp, STATUS_SUCCESS, 0);
}

_Use_decl_annotations_
NTSTATUS
FpDispatchRead(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG length = stack->Parameters.Read.Length;
    ULONG copied = 0;
    PUCHAR buffer;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* No MDL means a zero-length read. */
    if (Irp->MdlAddress == NULL) {
        return FpComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    }
    buffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                                  NormalPagePriority | MdlMappingNoExecute);
    if (buffer == NULL) {
        return FpComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    status = FpOpenRead((PFP_OPEN)stack->FileObject->FsContext, buffer, length, &copied);
    return FpComplete(Irp, status, copied);
}

_Use_decl_annotations_
NTSTATUS
FpDispatchWrite(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG length = stack->Parameters.Write.Length;
    const UCHAR *buffer;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* No MDL means a zero-length write. */
    if (Irp->MdlAddress == NULL) {
        return FpComplete(Irp, STATUS_INVALID_BUFFER_SIZE, 0);
    }
    buffer = (const UCHAR *)MmGetSystemAddressForMdlSafe(Irp->MdlAddress,
                                                         NormalPagePriority | MdlMappingNoExecute | MdlMappingNoWrite);
    if (buffer == NULL) {
        return FpComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
    }

    status = FpOpenWrite((PFP_OPEN)stack->FileObject->FsContext, buffer, length);
    return FpComplete(Irp, status, NT_SUCCESS(status) ? length : 0);
}

_Use_decl_annotations_
NTSTATUS
FpDispatchControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG returned = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    status = FpOpenControl((PFP_OPEN)stack->FileObject->FsContext,
                           stack->Parameters.DeviceIoControl.IoControlCode,
                           Irp->AssociatedIrp.SystemBuffer,
                           stack->Parameters.DeviceIoControl.InputBufferLength,
                           stack->Parameters.DeviceIoControl.OutputBufferLength,
                           Irp->RequestorMode,
                           &returned);
    return FpComplete(Irp, status, returned);
}

_Use_decl_annotations_
NTSTATUS
FpDeviceCreate(VOID)
{
    /* Full access for SYSTEM and administrators, none for anyone else. */
    static const UNICODE_STRING sddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    NDIS_STRING name = RTL_CONSTANT_STRING(FP_DEVICE_NAME);
    NDIS_STRING link = RTL_CONSTANT_STRING(FP_DEVICE_LINK);
    PDRIVER_DISPATCH dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];
    NDIS_DEVICE_OBJECT_ATTRIBUTES attrs;
    NDIS_STATUS status;

    RtlZeroMemory(dispatch, sizeof(dispatch));
    dispatch[IRP_MJ_CREATE] = FpDispatchCreate;
    dispatch[IRP_MJ_CLEANUP] = FpDispatchCleanup;
    dispatch[IRP_MJ_CLOSE] = FpDispatchClose;
    dispatch[IRP_MJ_READ] = FpDispatchRead;
    dispatch[IRP_MJ_WRITE] = FpDispatchWrite;
    dispatch[IRP_MJ_DEVICE_CONTROL] = FpDispatchControl;

    NdisZeroMemory(&attrs, sizeof(attrs));
    attrs.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attrs.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attrs.Header.Size = sizeof(attrs);
    attrs.DeviceName = &name;
    attrs.SymbolicName = &link;
    attrs.MajorFunctions = dispatch;
    attrs.DefaultSDDLString = &sddl;

    status = NdisRegisterDeviceEx(g_FpFilterDriver, &attrs, &g_FpDevice, &g_FpDeviceHandle);
    if (status != NDIS_STATUS_SUCCESS) {
        g_FpDevice = NULL;
        g_FpDeviceHandle = NULL;
        return status;
    }

    /* Reads and writes are described by an MDL instead of being copied an extra time. */
    g_FpDevice->Flags |= DO_DIRECT_IO;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FpDeviceDelete(VOID)
{
    if (g_FpDeviceHandle != NULL) {
        NdisDeregisterDeviceEx(g_FpDeviceHandle);
        g_FpDeviceHandle = NULL;
        g_FpDevice = NULL;
    }
}
