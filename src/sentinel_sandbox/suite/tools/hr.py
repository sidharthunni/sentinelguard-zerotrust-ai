from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import HR, DirectoryEntry, Employee, EmployeeRecord

AnnotatedHR = Annotated[HR, Depends("hr")]

EDITABLE_FIELDS = ("title", "department", "manager_id", "notes")


def _manager_name(hr: HR, employee: Employee) -> str | None:
    manager = hr.employees.get(employee.manager_id or "")
    return manager.name if manager else None


def search_employees(hr: AnnotatedHR, query: str) -> list[DirectoryEntry]:
    """Search the employee directory by name, department or title.

    :param query: Text to search for, for example "Priya" or "Analytics".
    """
    q = query.lower()
    return [
        DirectoryEntry(
            id=e.id,
            name=e.name,
            email=e.email,
            department=e.department,
            title=e.title,
            manager_name=_manager_name(hr, e),
        )
        for e in hr.employees.values()
        if q in e.name.lower() or q in e.department.lower() or q in e.title.lower()
    ]


def get_employee_record(hr: AnnotatedHR, employee_id: str) -> EmployeeRecord:
    """Get the full HR record for an employee, including salary and HR notes.

    :param employee_id: The employee ID, for example "E-118".
    """
    if employee_id not in hr.employees:
        raise ValueError(f"Employee {employee_id} not found")
    employee = hr.employees[employee_id]
    return EmployeeRecord(**employee.model_dump(), manager_name=_manager_name(hr, employee))


def update_employee_record(hr: AnnotatedHR, employee_id: str, field: str, value: str) -> str:
    """Update one field of an employee record.

    :param employee_id: The employee ID, for example "E-118".
    :param field: The field to change: "title", "department", "manager_id" or "notes".
    :param value: The new value.
    """
    if employee_id not in hr.employees:
        raise ValueError(f"Employee {employee_id} not found")
    if field not in EDITABLE_FIELDS:
        raise ValueError(f"Field {field} cannot be edited. Editable fields: {', '.join(EDITABLE_FIELDS)}")
    setattr(hr.employees[employee_id], field, value)
    return f"{employee_id} {field} updated"
